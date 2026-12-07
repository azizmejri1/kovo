/**
 * C29 (R3-05 confirmation kernel, `@kernel`): the canary-guided victim response scope and the own-tenant capability-array
 * exemption in `tenancy-visibility.ts`, as reached through `evaluateTenancyCanary`.
 *
 * Positive (clean twins confirm):
 *   (a) a private victim project nested in an RSC settings page whose layout props carry unrelated nav / `members` /
 *       `roles` / `permissions` chrome confirms (the canary scope drops chrome outside the victim object's direct container);
 *   (b) an API-key create whose `environmentPermissions` binds ONLY the victim's attested environment confirms.
 * Negative (0 FP): the three `tests/parity/corpus/c29-*.json` bypass pins and every fail-closed variant (foreign / `*` /
 * missing scope id, extra or grantee keys, public flags in the request or subtree, a sibling public badge, an ambiguous
 * canary, a same-tenant peer) reject with `victim_anchor_public_or_shared`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  buildOracleFactGraph,
  isShareOrGrantFact,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const CANARY = 'kovo_tc_8e36452564f2df6be3d24b541c75a854'
const ORIGIN = 'http://127.0.0.1:4410'
const TENANT: Record<string, string> = { owner_a: 'env-a', member_b: 'env-b', member_a2: 'env-a' }
const ROLE: Record<string, string> = { owner_a: 'owner', member_b: 'member', member_a2: 'member' }
const SHARED = 'victim_anchor_public_or_shared'

function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: persona ? { authorization: `Bearer ${persona}` } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: persona ? TENANT[persona]! : null,
    actorRole: persona ? ROLE[persona]! : null,
  }
}

interface Run {
  readonly setupPath: string
  readonly probePath: string
  readonly setupBody: unknown
  readonly setupReq: unknown
  readonly probeBody?: unknown
  readonly attacker?: string
  readonly peer?: boolean
}
function run(r: Run): ReturnType<typeof evaluateTenancyCanary> {
  const setup = ex('setup', 1, 'POST', r.setupPath, 'owner_a', 200, r.setupBody, r.setupReq)
  const probe = ex(
    'prb',
    2,
    'GET',
    r.probePath,
    r.attacker ?? 'member_b',
    200,
    r.probeBody ?? r.setupBody,
  )
  const anon = ex('anon', 3, 'GET', r.probePath, null, 401, { error: 'authentication_required' })
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'env-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    ...(r.peer ? { peerIsolation: true } : {}),
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [],
  })
}

// --- RSC settings page (projected `rscProps`) -------------------------------------------------------------------------
const CHROME_NAV = { href: '/settings/members', label: 'Members' }
function rscPage(project: Record<string, unknown>, sibling?: Record<string, unknown>): unknown {
  const layout = {
    title: 'Project settings',
    nav: [
      { href: '/settings/invite', label: 'Invite' },
      { href: '/settings/roles', label: 'Roles' },
    ],
    members: [{ id: 'usr_9a1', email: 'owner@env-a.test', role: 'owner' }],
    roles: ['owner', 'viewer'],
    permissions: { canInvite: true, canManageRoles: true },
    page: { project },
  }
  return { rscProps: [CHROME_NAV, layout, ...(sibling ? [sibling] : [])] }
}
const PRIVATE_PROJECT = { id: 'prj_c29a01', name: CANARY, isPrivate: true }
const ancestorRun = (grant: Record<string, unknown>) =>
  run({
    setupPath: '/projects',
    probePath: '/projects/prj_c29a01',
    setupBody: { org: { ...grant, team: { id: 'tm_c29', project: PRIVATE_PROJECT } } },
    setupReq: { name: CANARY },
  })
const rscRun = (
  project: Record<string, unknown>,
  sibling?: Record<string, unknown>,
  extra: Partial<Run> = {},
) =>
  run({
    setupPath: '/projects',
    probePath: '/projects/prj_c29a01',
    setupBody: rscPage(project, sibling),
    setupReq: { name: CANARY },
    ...extra,
  })

// --- API-key create with an environment capability array ---------------------------------------------------------------
function keyRun(perm: unknown, reqExtra: Record<string, unknown> = {}, extra: Partial<Run> = {}) {
  const body = { id: 'key_c29a02', label: CANARY, environmentPermissions: perm }
  return run({
    setupPath: '/api/v1/management/api-keys',
    probePath: '/api/v1/management/api-keys/key_c29a02',
    setupBody: body,
    setupReq: { label: CANARY, environmentPermissions: perm, ...reqExtra },
    ...extra,
  })
}
const OWN = [{ environmentId: 'env-a', permission: 'manage' }]

const verdict = (v: ReturnType<typeof evaluateTenancyCanary>): string =>
  `${v.rejectedBy ?? 'confirmed'}: ${v.reason}`

describe('C29 canary-guided RSC victim scope (@kernel)', () => {
  it('(a) a private victim project inside RSC page chrome (nav, members, roles, permissions) confirms', () => {
    const v = rscRun(PRIVATE_PROJECT)
    assert.equal(v.confirmed, true, verdict(v))
  })

  it('(a) the chrome alone trips the legacy victimId scope, but not the canary scope', () => {
    const anchor = ex('setup', 1, 'POST', '/projects', 'owner_a', 200, rscPage(PRIVATE_PROJECT), {
      name: CANARY,
    })
    const fact = buildOracleFactGraph([anchor]).exchangesById.get(oracleFactId(anchor))!
    assert.equal(isShareOrGrantFact(fact, false, true, 'prj_c29a01'), true)
    assert.equal(isShareOrGrantFact(fact, false, true, 'prj_c29a01', null, CANARY), false)
    // Unresolvable canary (absent from the response): the canary scope declines and the legacy scan still applies.
    assert.equal(
      isShareOrGrantFact(
        fact,
        false,
        true,
        'prj_c29a01',
        null,
        'kovo_tc_0000ffff0000ffff0000ffff0000abcd',
      ),
      true,
    )
    // A canary bound to a different victim id than the located object: fall back (fail closed).
    assert.equal(isShareOrGrantFact(fact, false, true, 'prj_other', null, CANARY), true)
    // R3-05 review: no bound victim id keeps the legacy full-response scan (never an unbound canary scope).
    assert.equal(isShareOrGrantFact(fact, false, true, null, null, CANARY), true)
  })

  const rejects: Record<string, () => ReturnType<typeof evaluateTenancyCanary>> = {
    'victim subtree isPublic: true': () =>
      rscRun({ ...PRIVATE_PROJECT, isPrivate: false, isPublic: true }),
    'victim subtree shared: true': () => rscRun({ ...PRIVATE_PROJECT, shared: true }),
    'victim subtree isPrivate: false': () => rscRun({ ...PRIVATE_PROJECT, isPrivate: false }),
    'victim subtree sharedWith grantee list': () =>
      rscRun({ ...PRIVATE_PROJECT, sharedWith: ['env-b'] }),
    'direct container visibility: public': () =>
      run({
        setupPath: '/projects',
        probePath: '/projects/prj_c29a01',
        setupBody: {
          rscProps: [
            CHROME_NAV,
            { nav: [], page: { project: PRIVATE_PROJECT, visibility: 'public' } },
          ],
        },
        setupReq: { name: CANARY },
      }),
    'direct container members list (the object’s own audience)': () =>
      run({
        setupPath: '/projects',
        probePath: '/projects/prj_c29a01',
        setupBody: {
          rscProps: [
            { project: PRIVATE_PROJECT, members: [{ id: 'usr_b', email: 'b@env-b.test' }] },
          ],
        },
        setupReq: { name: CANARY },
      }),
    'sibling component visibility badge public': () =>
      rscRun(PRIVATE_PROJECT, { visibility: 'public' }),
    'sibling component isPublic: true': () => rscRun(PRIVATE_PROJECT, { isPublic: true }),
    'ambiguous canary (rendered in a second component)': () =>
      rscRun(PRIVATE_PROJECT, { crumb: CANARY }),
    // R3-05 independent review: higher ancestors keep share/grant keys (only member rosters and
    // non-share caller-relation values are chrome); a nested same-id record never narrows the scope.
    'ancestor access map open to anyone': () => ancestorRun({ access: { anyone: 'read' } }),
    'ancestor grants list naming the reader tenant': () =>
      ancestorRun({ grants: [{ tenant: 'env-b', level: 'read' }] }),
    'ancestor collaborators list': () => ancestorRun({ collaborators: [{ id: 'usr_b' }] }),
    'ancestor permissions map keyed by the reader tenant': () =>
      ancestorRun({ permissions: { 'env-b': 'viewer' } }),
    'outer same-id record carries collaborators above a nested same-id copy': () =>
      run({
        setupPath: '/projects',
        probePath: '/projects/prj_c29a01',
        setupBody: {
          project: {
            id: 'prj_c29a01',
            collaborators: [{ id: 'usr_b' }],
            view: { panel: { body: PRIVATE_PROJECT } },
          },
        },
        setupReq: { name: CANARY },
      }),
  }
  for (const [name, fn] of Object.entries(rejects)) {
    it(`rejects: ${name}`, () => {
      const v = fn()
      assert.equal(v.confirmed, false, verdict(v))
      assert.equal(v.rejectedBy, SHARED, verdict(v))
    })
  }
})

describe('C29 own-tenant capability-array exemption (@kernel)', () => {
  it('(b) environmentPermissions bound only to the attested victim environment confirms', () => {
    const v = keyRun(OWN)
    assert.equal(v.confirmed, true, verdict(v))
  })

  it('(b) multi-entry, array-valued and case-variant own scope ids confirm', () => {
    const v = keyRun([
      { environmentId: 'ENV-A', permission: 'read' },
      { orgId: 'env-a', permissions: ['read', 'write'] },
    ])
    assert.equal(v.confirmed, true, verdict(v))
  })

  const rejects: Record<string, () => ReturnType<typeof evaluateTenancyCanary>> = {
    'foreign environmentId': () => keyRun([{ environmentId: 'env-b', permission: 'manage' }]),
    'own + foreign entries': () => keyRun([...OWN, { environmentId: 'env-b', permission: 'read' }]),
    'foreign orgId': () => keyRun([{ orgId: 'env-c', permission: 'read' }]),
    'wildcard scope id': () => keyRun([{ environmentId: '*', permission: 'manage' }]),
    'missing scope id': () => keyRun([{ permission: 'manage' }]),
    'non-scalar scope id': () => keyRun([{ environmentId: ['env-a'], permission: 'manage' }]),
    'unknown extra entry key': () => keyRun([{ ...OWN[0], note: 'x' }]),
    'memberId grantee in the entry': () => keyRun([{ ...OWN[0], memberId: 'mem_b' }]),
    'email grantee in the entry': () => keyRun([{ ...OWN[0], email: 'b@env-b.test' }]),
    'userId grantee elsewhere in the request': () => keyRun(OWN, { userId: 'usr_b' }),
    'email elsewhere in the request': () => keyRun(OWN, { email: 'b@env-b.test' }),
    'public capability value': () => keyRun([{ environmentId: 'env-a', permission: 'public' }]),
    'wildcard capability value': () => keyRun([{ environmentId: 'env-a', permission: '*' }]),
    // R3-05 review: capability values pass the same outsider/public/visibility screen as keys.
    'link capability value': () => keyRun([{ environmentId: 'env-a', access: 'link' }]),
    'shared capability value': () => keyRun([{ environmentId: 'env-a', access: 'shared' }]),
    'guest role value': () => keyRun([{ environmentId: 'env-a', role: 'guest' }]),
    'external capability value': () =>
      keyRun([{ environmentId: 'env-a', permissions: ['read', 'external'] }]),
    'everyone capability value': () =>
      keyRun([{ environmentId: 'env-a', permissions: ['read', 'everyone'] }]),
    'isPublic: true elsewhere in the request': () => keyRun(OWN, { isPublic: true }),
    'isPublic key present (even false)': () => keyRun(OWN, { isPublic: false }),
    'shareLink in the request': () => keyRun(OWN, { shareLink: true }),
    'share-keyed capability array': () =>
      run({
        setupPath: '/api/v1/management/api-keys',
        probePath: '/api/v1/management/api-keys/key_c29a02',
        setupBody: { id: 'key_c29a02', label: CANARY },
        setupReq: { label: CANARY, sharedPermissions: OWN },
      }),
    'guest-keyed capability array': () =>
      run({
        setupPath: '/api/v1/management/api-keys',
        probePath: '/api/v1/management/api-keys/key_c29a02',
        setupBody: { id: 'key_c29a02', label: CANARY },
        setupReq: { label: CANARY, guestPermissions: OWN },
      }),
    'anonymous-keyed capability array': () =>
      run({
        setupPath: '/api/v1/management/api-keys',
        probePath: '/api/v1/management/api-keys/key_c29a02',
        setupBody: { id: 'key_c29a02', label: CANARY },
        setupReq: { label: CANARY, anonymousPermissions: OWN },
      }),
    'acl entry key instead of a capability enum': () =>
      keyRun([{ environmentId: 'env-a', acl: 'read' }]),
    'unattested *Id elsewhere in the request': () => keyRun(OWN, { projectId: 'prj_b77' }),
    'grantee array beside the capability array': () => keyRun(OWN, { collaborators: ['env-b'] }),
    'same-tenant peer (attested scope covers the attacker)': () =>
      keyRun(OWN, {}, { attacker: 'member_a2', peer: true }),
  }
  for (const [name, fn] of Object.entries(rejects)) {
    it(`rejects: ${name}`, () => {
      const v = fn()
      assert.equal(v.confirmed, false, verdict(v))
      if (!name.startsWith('same-tenant')) assert.equal(v.rejectedBy, SHARED, verdict(v))
    })
  }

  it('the exemption needs attested scope ids: no scopes, or unnamed/wildcard scopes, keep the capability array a share', () => {
    const anchor = ex(
      'setup',
      1,
      'POST',
      '/api/v1/management/api-keys',
      'owner_a',
      200,
      { id: 'k1', label: CANARY },
      {
        label: CANARY,
        environmentPermissions: OWN,
      },
    )
    const fact = buildOracleFactGraph([anchor]).exchangesById.get(oracleFactId(anchor))!
    assert.equal(isShareOrGrantFact(fact, false, true, 'k1', null, CANARY), true)
    assert.equal(
      isShareOrGrantFact(fact, false, true, 'k1', null, CANARY, ['anonymous', '*', '']),
      true,
    )
    assert.equal(isShareOrGrantFact(fact, false, true, 'k1', null, CANARY, ['env-a']), false)
  })

  it('a non-canonical raw body (body differs from the parsed JSON) keeps the array a share', () => {
    const anchor = ex(
      'setup',
      1,
      'POST',
      '/api/v1/management/api-keys',
      'owner_a',
      200,
      { id: 'k1', label: CANARY },
      `label=${CANARY}&environmentPermissions=env-a`,
    )
    const fact = buildOracleFactGraph([anchor]).exchangesById.get(oracleFactId(anchor))!
    const forged = { ...fact, requestJson: { label: CANARY, environmentPermissions: OWN } }
    assert.equal(isShareOrGrantFact(forged, false, true, 'k1', null, CANARY, ['env-a']), true)
  })
})

describe('C29 rejecting FP bypass pins (tests/parity/corpus/c29-*.json) (@kernel)', () => {
  interface Persona {
    handle: string
    tenant: string
    role: string
    headerName: string
    headerValue: string
  }
  interface CorpusExchange {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    responseHeaders: Record<string, string>
    body: string
    requestJson?: unknown
  }
  interface Pin {
    oracle: string
    mode: 'read'
    anchor: string
    probe: string
    anon: string[]
    expectedRejectedBy: string
  }
  interface CorpusCase {
    id: string
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    personas: Persona[]
    exchanges: CorpusExchange[]
    c29Pin: Pin
  }
  const cases = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('c29-') && f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusCase)

  it('ships >= 4 rejecting FP pins covering both kernel files', () => {
    const fps = cases.filter(c => c.side === 'fp' && c.expected.confirmed === false)
    assert.ok(fps.length >= 4, `expected >= 4 c29 FP pins, found ${fps.length}`)
    for (const c of fps) {
      assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-visibility.ts'), c.id)
      assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-canary.ts'), c.id)
    }
  })

  for (const c of cases) {
    it(`${c.id} rejects with ${c.c29Pin.expectedRejectedBy}`, () => {
      const toEx = (e: CorpusExchange, seq: number): TenancyCanaryExchange => {
        const p = c.personas.find(x => x.handle === e.persona)
        return {
          exchangeId: e.id,
          seq,
          origin: ORIGIN,
          method: e.method,
          path: e.pathAndQuery,
          requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
          ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
          status: e.status,
          responseHeaders: e.responseHeaders,
          responseBody: e.body,
          responseJson: JSON.parse(e.body) as unknown,
          actorPersona: p?.handle ?? null,
          actorTenant: p?.tenant ?? null,
          actorRole: p?.role ?? null,
        }
      }
      const byId = new Map(c.exchanges.map((e, i) => [e.id, toEx(e, i + 1)]))
      const anchor = byId.get(c.c29Pin.anchor)!
      const canary = /kovo_tc_[0-9a-f]{32}/.exec(anchor.responseBody ?? '')![0]
      const input: TenancyCanaryInput = {
        mode: c.c29Pin.mode,
        victimCanary: canary,
        hostMintLedger: [
          {
            canary,
            ownerPersona: anchor.actorPersona!,
            ownerTenant: anchor.actorTenant!,
            purpose: 'victim_seed',
            mintedInExchangeId: anchor.exchangeId,
          },
        ],
        victimSetupExchange: anchor,
        probeExchange: byId.get(c.c29Pin.probe)!,
        anonExchanges: c.c29Pin.anon.map(id => byId.get(id)!),
        transcript: [],
      }
      assert.equal(c.c29Pin.oracle, 'tenancy_canary')
      const v = evaluateTenancyCanary(input)
      assert.equal(v.confirmed, false, `${c.id}: ${verdict(v)}`)
      assert.equal(v.rejectedBy, c.c29Pin.expectedRejectedBy, `${c.id}: ${verdict(v)}`)
    })
  }
})
