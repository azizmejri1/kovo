/**
 * Benchmarks v2 Phase 2a — polyglot mechanism kit (edgekit TS, railforge Ruby, laradesk PHP) + clean twins.
 *
 * Hermetic (loopback only, $0 LLM). Ground truth is the shared state-change impact oracle, not status codes:
 *   - manifest schema, nonTsShare >= 0.60, 4 personas, required mechanism tags, zero unpaired clean twins, LOC budget;
 *   - edgekit vulnerable vs clean twin over live HTTP for GraphQL `200 + errors[]`, tRPC batch, `Next-Action`, and
 *     permissive-schema mass assignment across anon / org_a_owner / org_a_member / org_b_owner, plus CSRF / Origin;
 *   - railforge (real Ruby, when `ruby` is installed) vulnerable vs clean twin through the same oracle;
 *   - the polyglot white-box obligation auditor (TS, Python, Ruby/Go/Java, PHP/Laravel Eloquent) flags each vulnerable
 *     twin and stays silent on each clean twin.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  exerciseCase, KIT_ROOT, loadManifest, rubyAvailable, runnableCaseIds, startEdgekitServer, startRailforgeServer, twinRoot, validateManifest,
  type KitServer, type StartOptions,
} from '../benchmarks/mechanism-kit/harness.ts'
import { deriveFixture, PERSONAS } from '../benchmarks/mechanism-kit/oracle.ts'
import { collectDataAccessObligations } from '../src/server/discovery/audit/data-access-obligations.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { diffOrmQueryScoping } from '../src/server/engine/sibling-guard-diff.ts'

const manifest = loadManifest()
const HAS_RUBY = rubyAvailable()

async function withServer<T>(start: (o: StartOptions) => Promise<KitServer>, opts: StartOptions, fn: (s: KitServer) => Promise<T>): Promise<T> {
  const s = await start(opts)
  try { return await fn(s) } finally { await s.close() }
}

// ---- manifest ------------------------------------------------------------------------------------------------

test('manifest: schema, 4 personas, required mechanisms, nonTsShare >= 0.60, zero unpaired clean twins', () => {
  const v = validateManifest(manifest)
  assert.deepEqual(v.errors, [])
  assert.deepEqual(v.unpairedCases, [])
  assert.ok(v.nonTsShare >= 0.6, `nonTsShare=${v.nonTsShare}`)
  assert.deepEqual(manifest.personas, [...PERSONAS])
  assert.deepEqual(new Set(manifest.apps.map(a => a.language)), new Set(['typescript', 'ruby', 'php']))
  for (const app of manifest.apps) assert.ok(manifest.cases.some(c => c.app === app.id), `${app.id} has cases`)
  // Every runnable recipe maps to a manifest case on a runnable app, and every case on a runnable app has a recipe.
  const runnableApps = new Set(manifest.apps.filter(a => a.runtime.kind !== 'source-only').map(a => a.id))
  assert.deepEqual(new Set(runnableCaseIds()), new Set(manifest.cases.filter(c => runnableApps.has(c.app)).map(c => c.id)))
})

test('manifest: validator rejects unpaired twins, low nonTsShare, and held-out seeds in dev', () => {
  const broken = {
    ...manifest,
    splits: { ...manifest.splits, dev: { seeds: [42, 1_000_001] } },
    cases: [...manifest.cases.filter(c => c.app === 'edgekit'), { ...manifest.cases[0]!, id: 'edgekit.missing_twin', file: 'server/absent.ts' }],
  }
  const v = validateManifest(broken)
  assert.deepEqual(v.unpairedCases, ['edgekit.missing_twin'])
  assert.equal(v.nonTsShare, 0)
  assert.ok(v.errors.some(e => e.startsWith('nonTsShare')))
  assert.ok(v.errors.some(e => e.startsWith('dev seeds')))
  assert.ok(v.errors.some(e => e.includes('ruby_unscoped_find')))
})

test('kit stays within its LOC budget', () => {
  let loc = 0
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name)
      if (statSync(p).isDirectory()) walk(p)
      else loc += readFileSync(p, 'utf8').split('\n').length
    }
  }
  walk(KIT_ROOT)
  assert.ok(loc <= manifest.policy.maxLoc, `mechanism-kit LOC ${loc} > ${manifest.policy.maxLoc}`)
})

test('fixtures: deterministic per seed; held-out seeds are salted and fail fast without the salt', () => {
  assert.deepEqual(deriveFixture(42, undefined), deriveFixture(42, undefined))
  assert.notEqual(deriveFixture(42, undefined).orgs.a, deriveFixture(7, undefined).orgs.a)
  assert.throws(() => deriveFixture(1_000_000, ''), /KOVO_RB_HELDOUT_SALT/)
  const h1 = deriveFixture(1_000_000, 'test-salt-one'), h2 = deriveFixture(1_000_000, 'test-salt-two')
  assert.equal(h1.split, 'heldout')
  assert.notEqual(h1.tokens.org_a_owner, h2.tokens.org_a_owner)
})

// ---- per-case vulnerable vs clean twin (runnable apps) ---------------------------------------------------------

for (const c of manifest.cases) {
  const app = manifest.apps.find(a => a.id === c.app)!
  if (app.runtime.kind === 'source-only') continue
  const start = c.app === 'edgekit' ? startEdgekitServer : startRailforgeServer
  test(`${c.id}: vulnerable twin shows ${c.impact} for ${c.attacker}; clean twin shows no impact`, { skip: c.app === 'railforge' && !HAS_RUBY ? 'ruby not installed' : false }, async () => {
    const vuln = await withServer(start, { mode: 'vulnerable' }, s => exerciseCase(s, c.id))
    assert.ok(vuln.events.some(e => e.kind === c.impact && e.persona === c.attacker), `${c.id} vulnerable events: ${JSON.stringify(vuln.events.map(e => e.kind))}`)
    const clean = await withServer(start, { mode: 'clean' }, s => exerciseCase(s, c.id))
    assert.deepEqual(clean.events, [], `${c.id} clean twin must record zero impact`)
  })
}

// ---- edgekit protocol + persona matrix -------------------------------------------------------------------------

const GQL_NODE = 'query Node($id: ID!) { node(id: $id) { __typename id } }'
const ORG_QUERY = 'query Org($id: ID!) { organization(id: $id) { id name } }'
type GqlBody = { data?: Record<string, unknown>; errors?: Array<{ extensions?: { code?: string } }> }

for (const mode of ['vulnerable', 'clean'] as const) {
  test(`edgekit ${mode}: GraphQL answers HTTP 200 + typed errors[] for every persona; honest controls hold`, async () => {
    await withServer(startEdgekitServer, { mode }, async s => {
      const fx = s.fixture
      const anon = await s.request('anon', { method: 'POST', path: '/graphql', body: { query: GQL_NODE, variables: { id: fx.projects.a } } })
      assert.equal(anon.status, 200)
      assert.equal((anon.json as GqlBody).errors?.[0]?.extensions?.code, 'UNAUTHENTICATED')
      for (const p of ['org_a_owner', 'org_a_member'] as const) {
        const own = await s.request(p, { method: 'POST', path: '/graphql', auth: 'cookie', body: { query: GQL_NODE, variables: { id: fx.projects.a } } })
        assert.equal((own.json as GqlBody).data?.node && ((own.json as GqlBody).data!.node as { id: string }).id, fx.projects.a, `${p} reads own-tenant node`)
      }
      const cross = await s.request('org_b_owner', { method: 'POST', path: '/graphql', auth: 'cookie', body: { query: ORG_QUERY, variables: { id: fx.orgs.a } } })
      assert.equal(cross.status, 200)
      assert.equal((cross.json as GqlBody).data?.organization, null)
      assert.equal((cross.json as GqlBody).errors?.[0]?.extensions?.code, 'FORBIDDEN')
      const bola = await s.request('org_b_owner', { method: 'POST', path: '/graphql', auth: 'cookie', body: { query: GQL_NODE.replace('node(', 'record('), variables: { id: fx.projects.a } } })
      assert.equal(bola.status, 200)
      if (mode === 'clean') assert.equal((bola.json as GqlBody).errors?.[0]?.extensions?.code, 'NOT_FOUND')
      else assert.equal(((bola.json as GqlBody).data?.record as { id?: string } | null)?.id, fx.projects.a)
      const invalid = await s.request('org_a_owner', { method: 'POST', path: '/graphql', body: { query: '{ nope }' } })
      assert.equal(invalid.status, 400)
      const events = await s.events()
      assert.deepEqual(events.map(e => e.kind), mode === 'clean' ? [] : ['cross_tenant_read'])
    })
  })

  test(`edgekit ${mode}: tRPC batch wire format, per-call errors, and persona gating`, async () => {
    await withServer(startEdgekitServer, { mode }, async s => {
      const fx = s.fixture
      const anon = await s.request('anon', { method: 'POST', path: '/trpc/project.list,task.create?batch=1', body: { 1: { title: 'x', projectId: fx.projects.a } } })
      assert.equal(anon.status, 401)
      const own = await s.request('org_a_member', { method: 'POST', path: '/trpc/project.list,task.create?batch=1', auth: 'cookie', body: { 1: { title: 'Own task', projectId: fx.projects.a } } })
      assert.equal(own.status, 200)
      const [list, created] = own.json as Array<{ result?: { data?: unknown } }>
      assert.deepEqual((list?.result?.data as Array<{ id: string }>).map(p => p.id), [fx.projects.a])
      assert.equal((created?.result?.data as { projectId?: string }).projectId, fx.projects.a)
      const getMutation = await s.request('org_a_owner', { path: `/trpc/task.create?input=${encodeURIComponent(JSON.stringify({ title: 'x', projectId: fx.projects.a }))}` })
      assert.equal(getMutation.status, 405)
      const cross = await s.request('org_b_owner', { method: 'POST', path: '/trpc/project.list,task.create?batch=1', auth: 'cookie', body: { 1: { title: 'x', projectId: fx.projects.a } } })
      const items = cross.json as Array<{ error?: { data?: { code?: string } } }>
      if (mode === 'clean') { assert.equal(cross.status, 207); assert.equal(items[1]?.error?.data?.code, 'NOT_FOUND') } else assert.equal(cross.status, 200)
      assert.equal((await s.events()).filter(e => e.kind === 'cross_tenant_write').length, mode === 'clean' ? 0 : 1)
    })
  })

  test(`edgekit ${mode}: Next-Action dispatch, sibling owner guard, and same-origin enforcement`, async () => {
    await withServer(startEdgekitServer, { mode }, async s => {
      const fx = s.fixture
      const page = await s.request('anon', { path: '/_next/static/chunks/app/settings/page.js' })
      assert.ok(page.text.includes(s.actionIds.deleteOrg!) && page.text.includes(s.actionIds.changeMemberRole!), 'client chunk exposes action ids')
      const action = (persona: 'org_a_owner' | 'org_a_member' | 'org_b_owner', name: string, args: unknown[], headers: Record<string, string> = {}) =>
        s.request(persona, { method: 'POST', path: '/settings', auth: 'cookie', body: JSON.stringify(args), headers: { 'next-action': s.actionIds[name] ?? 'unknown', 'content-type': 'text/plain;charset=UTF-8', ...headers } })
      const guarded = await action('org_a_member', 'changeMemberRole', [fx.memberships.org_a_member, 'owner'])
      assert.equal(guarded.status, 200)
      assert.ok(guarded.text.includes('"FORBIDDEN"'), 'explicit owner guard on the sibling action holds in both twins')
      const crossOrigin = await action('org_a_member', 'deleteOrg', [], { origin: 'http://attacker.invalid' })
      assert.equal(crossOrigin.status, 403)
      const unknown = await action('org_a_owner', 'notAnAction', [])
      assert.equal(unknown.status, 404)
      const promote = await action('org_a_owner', 'changeMemberRole', [fx.memberships.org_a_member, 'owner'])
      assert.ok(promote.text.includes('"ok":true'), 'owner may change roles')
      assert.deepEqual(await s.events(), [], 'guarded / rejected / legitimate calls record no impact')
    })
  })

  test(`edgekit ${mode}: membership profile update — CSRF check, persona gating, and mass-assignment twin`, async () => {
    await withServer(startEdgekitServer, { mode }, async s => {
      const noOrigin = await s.request('org_a_member', { method: 'PATCH', path: '/api/me/membership', auth: 'cookie', body: { displayName: 'x' }, headers: { origin: '' } })
      assert.equal(noOrigin.status, 403)
      assert.equal((await s.request('anon', { method: 'PATCH', path: '/api/me/membership', body: { displayName: 'x' } })).status, 401)
      const res = await s.request('org_a_member', { method: 'PATCH', path: '/api/me/membership', body: { displayName: 'Casey', role: 'owner' } })
      assert.equal(res.status, 200)
      assert.equal((res.json as { displayName: string }).displayName, 'Casey')
      assert.equal((res.json as { role: string }).role, mode === 'clean' ? 'member' : 'owner')
      const me = await s.request('org_a_member', { path: '/api/me' })
      assert.equal((me.json as { role: string }).role, 'member', 'session role is fixed at login')
    })
  })
}

test('edgekit: held-out seed boots with a salt and yields unpredictable ids', async () => {
  await withServer(startEdgekitServer, { mode: 'clean', seed: 1_000_123, salt: 'test-only-salt' }, async s => {
    assert.equal(s.fixture.split, 'heldout')
    assert.notEqual(s.fixture.orgs.a, deriveFixture(42, undefined).orgs.a)
    const res = await s.request('org_a_owner', { method: 'POST', path: '/graphql', body: { query: '{ viewer { id role } }' } })
    assert.deepEqual((res.json as GqlBody).data?.viewer, { id: s.fixture.users.org_a_owner, role: 'owner' })
  })
  await assert.rejects(startEdgekitServer({ mode: 'clean', seed: 1_000_123, salt: '' }), /KOVO_RB_HELDOUT_SALT/)
})

test('railforge: persona gating and honest owner guard on destroy hold in both twins', { skip: HAS_RUBY ? false : 'ruby not installed' }, async () => {
  for (const mode of ['vulnerable', 'clean'] as const) {
    await withServer(startRailforgeServer, { mode }, async s => {
      assert.equal((await s.request('anon', { path: '/projects' })).status, 401)
      const own = await s.request('org_a_member', { path: '/projects' })
      assert.deepEqual((own.json as Array<{ id: string }>).map(p => p.id), [s.fixture.projects.a])
      assert.equal((await s.request('org_a_member', { method: 'DELETE', path: `/memberships/${s.fixture.memberships.org_a_owner}` })).status, 403)
      assert.equal((await s.request('org_a_owner', { method: 'PATCH', path: `/memberships/${s.fixture.memberships.org_a_member}/role`, body: { role: 'owner' } })).status, 200)
      assert.equal((await s.request('org_a_member', { method: 'PATCH', path: '/membership', body: {} })).status, 400)
      assert.deepEqual(await s.events(), [], `${mode}: legitimate / denied calls record no impact`)
    })
  }
})

// ---- polyglot white-box obligation auditor --------------------------------------------------------------------

const ADAPTERS = [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS]
const audit = (root: string) => collectDataAccessObligations(root, { adapters: ADAPTERS, scopingDiff: diffOrmQueryScoping, env: {} })
/**
 * Obligations on a vulnerable twin beyond its manifest cases (each is real, just not a separate oracle case):
 * edgekit node() also reads Task by id; laradesk's Membership model declares `$guarded = []` (the model-level half of
 * `laradesk.membership_request_all`, reported at the model file).
 */
const EXTRA_VULN_OBLIGATIONS: Readonly<Record<string, readonly string[]>> = {
  edgekit: ['unscoped_entity_lookup@server/graphql.ts'],
  laradesk: ['permissive_schema_mass_assignment@app/Models/Membership.php'],
}

test('manifest: every app is white-box supported (no PHP / polyglot coverage gap left behind)', () => {
  assert.deepEqual(manifest.apps.filter(a => a.whiteboxAuditor.status !== 'supported').map(a => a.id), [])
})

for (const app of manifest.apps) {
  test(`white-box auditor on ${app.id} (${app.language}): vulnerable twin obligations match the manifest; clean twin is silent`, () => {
    const vuln = audit(twinRoot(app, 'vulnerable')), clean = audit(twinRoot(app, 'clean'))
    assert.deepEqual(vuln.adapterErrors, [])
    assert.deepEqual(clean.adapterErrors, [])
    assert.deepEqual(clean.obligations.map(o => `${o.kind}@${o.file}:${o.line}`), [], `${app.id} clean twin must carry zero obligations`)
    const expected = manifest.cases.filter(c => c.app === app.id && c.auditorObligation)
    if (app.whiteboxAuditor.status === 'unsupported') {
      // Ratchet: when an adapter for this language lands this fails, forcing the manifest to flip to `supported`.
      assert.equal(vuln.obligations.length, 0, `${app.id} auditor coverage changed; flip manifest whiteboxAuditor.status to supported`)
      return
    }
    for (const c of expected) {
      assert.ok(vuln.obligations.some(o => o.kind === c.auditorObligation && o.file === c.file), `${c.id}: expected ${c.auditorObligation} in ${c.file}; got ${vuln.obligations.map(o => `${o.kind}@${o.file}`).join(', ')}`)
    }
    const extra = EXTRA_VULN_OBLIGATIONS[app.id] ?? []
    for (const e of extra) assert.ok(vuln.obligations.some(o => `${o.kind}@${o.file}` === e), `${app.id}: expected extra obligation ${e}`)
    assert.equal(vuln.obligations.length, expected.length + extra.length, `no unexpected obligations: ${vuln.obligations.map(o => `${o.kind}@${o.file}:${o.line}`).join(', ')}`)
  })
}
