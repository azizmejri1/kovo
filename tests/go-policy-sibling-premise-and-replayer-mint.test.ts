/**
 * Structural policy / witness guards (vulnerable + clean twins, 0 FP):
 *   1. Go struct-field method handlers (`hs.svc.Handle`) bind through the field's declared type to their unit and keep
 *      the group / route middleware role premise; an interface-typed field or an unguarded registration binds nothing.
 *   2. A concrete non-digit path segment (slug / channel) binds the unique most specific `:param` route template; an
 *      exact static route always wins and an ambiguous tie fails closed.
 *   3. An attested router sibling guard the kernel can never accept (read probe, 1–2 char subject, sub-admin role)
 *      does not shadow the operation's own verified premise.
 *   4. The witness replayer never replaces a valid recorded baseline id with an invalid fresh rebinding, so the scoped
 *      ledger always carries a bindable `victim_baseline_id` mint (never an empty victim canary); with no valid
 *      candidate the baseline prelude fails closed instead of minting the raw id, and read-only prelude steps never
 *      rebind the id map.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  routerSiblingPremiseEligible,
  slotResolvedRouteKey,
} from '../src/server/discovery/audit/sibling-premise-eligibility.ts'
import {
  attestSiblingRolePremise,
  resolveVerifiedRolePremise,
} from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { resolveHostRolePremises } from '../src/server/engine/tools/verify-finding-premises.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { WitnessReplayRound } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import {
  chooseBaselineMintId,
  preludeStepLearnsIds,
  resolveBaselineMintId,
} from '../src/server/verify/compiler/witness-replayer-mint-guard.ts'
import { isValidBaselineId } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Files = Readonly<Record<string, string>>

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-sibling-'))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text, 'utf8')
  }
  return root
}
function modelOf(files: Files): PolicyModel {
  const root = repoOf(files)
  try {
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

// ---- 1. Go struct-field method handlers ------------------------------------------------------------------------

const goServer = (fieldType: string): string =>
  [
    'package api',
    'type HTTPServer struct {',
    `\tPushGateway ${fieldType} \`json:"-"\``,
    '\tstore Store',
    '}',
  ].join('\n')
const goRoutes = (groupMw: string): string =>
  [
    'package api',
    'func (hs *HTTPServer) registerRoutes(r Router) {',
    '\treqAdmin := mw.ReqOrgAdmin',
    '\treqSignedIn := mw.ReqSignedIn',
    '\tr.Group("/api/live", func(live RouteRegister) {',
    '\t\tlive.Post("/push/:streamId", hs.PushGateway.Handle)',
    `\t}, ${groupMw})`,
    '}',
  ].join('\n')
const goHandler = (pkg: string, recv: string): string =>
  [
    `package ${pkg}`,
    `func (g *${recv}) Handle(c *Ctx) Response {`,
    '\tg.store.Push(c.Params(":streamId"))',
    '\treturn JSON(200, nil)',
    '}',
  ].join('\n')
const goFiles = (fieldType: string, groupMw: string): Files => ({
  'pkg/api/http_server.go': goServer(fieldType),
  'pkg/api/api.go': goRoutes(groupMw),
  // Two units share the method name `Handle`: only the field's declared type disambiguates them.
  'pkg/services/live/pushhttp/handler.go': goHandler('pushhttp', 'Gateway'),
  'pkg/services/other/handler.go': goHandler('other', 'Other'),
})
const PUSH_KEY = 'POST /api/live/push/:streamId'

test('Go struct-field handler `hs.X.Handle` binds to its typed unit and keeps the middleware role premise', () => {
  const m = modelOf(goFiles('*pushhttp.Gateway', 'reqAdmin'))
  const p = m.rolePremises.find(
    x => x.kind === 'whitebox_guard_premise' && x.operationHint === PUSH_KEY,
  )
  assert.ok(p, JSON.stringify(m.rolePremises))
  assert.deepEqual(p.requiredRoles, ['admin'])
  assert.equal(p.file, 'pkg/services/live/pushhttp/handler.go')
  assert.ok(
    m.rules.every(r => r.file !== 'pkg/services/other/handler.go'),
    'the same-named method never binds',
  )
})

test('0-FP: unguarded struct-field registration and interface-typed fields bind no role premise', () => {
  assert.deepEqual(modelOf(goFiles('*pushhttp.Gateway', 'reqSignedIn')).rolePremises, [])
  // An interface-typed field names no receiver type: the ambiguous `Handle` symbol stays unbound.
  assert.deepEqual(modelOf(goFiles('PushService', 'reqAdmin')).rolePremises, [])
})

// ---- 2. Non-digit parameterized route segments --------------------------------------------------------------------

const premise = (operationHint: string): PolicyModel['rolePremises'][number] => ({
  kind: 'whitebox_guard_premise',
  resource: 'push',
  operationHint,
  requiredRoles: ['admin'],
  file: 'pkg/api/push.go',
  line: 3,
  evidenceSummary: 'middleware on Handle requires admin',
})
const staticRule = (routeHint: string) =>
  ({
    routeHint,
    role: 'member',
    file: 'pkg/api/status.go',
    line: 2,
    enclosingSymbol: 'Status',
  }) as never

test('a non-digit concrete segment binds the `:param` route template premise', () => {
  const model = { rolePremises: [premise(PUSH_KEY)] }
  const hit = resolveVerifiedRolePremise(model, 'POST /api/live/push/probealpha')
  assert.equal(hit?.requiredRole, 'admin', JSON.stringify(hit))
  assert.equal(hit?.operationKey, PUSH_KEY)
  // `{param}` templates and another verb never cross-bind.
  const braces = { rolePremises: [premise('POST /api/live/push/{channel}')] }
  assert.equal(
    resolveVerifiedRolePremise(braces, 'POST /api/live/push/probealpha')?.requiredRole,
    'admin',
  )
  assert.equal(resolveVerifiedRolePremise(model, 'DELETE /api/live/push/probealpha'), undefined)
  assert.equal(resolveVerifiedRolePremise(model, 'POST /api/live/push/probealpha/extra'), undefined)
})

test('0-FP: an exact static route wins over `:param`; an ambiguous best-specificity tie binds nothing', () => {
  const withStatic = {
    rolePremises: [premise(PUSH_KEY)],
    rules: [staticRule('POST /api/live/push/status')],
  }
  assert.equal(resolveVerifiedRolePremise(withStatic, 'POST /api/live/push/status'), undefined)
  assert.equal(
    resolveVerifiedRolePremise(withStatic, 'POST /api/live/push/probealpha')?.requiredRole,
    'admin',
  )
  const tie = { rolePremises: [premise(PUSH_KEY), premise('POST /api/live/:kind/probealpha')] }
  assert.equal(resolveVerifiedRolePremise(tie, 'POST /api/live/push/probealpha'), undefined)
  // The most specific template wins over a looser one.
  assert.equal(
    slotResolvedRouteKey('GET /a/b/c', ['GET /a/:x/:y', 'GET /a/b/:y'], () => false),
    'GET /a/b/:y',
  )
})

test('Go struct-field premise binds a non-digit concrete probe key end to end', () => {
  const m = modelOf(goFiles('*pushhttp.Gateway', 'reqAdmin'))
  assert.equal(
    resolveVerifiedRolePremise(m, 'POST /api/live/push/probealpha')?.requiredRole,
    'admin',
  )
  assert.equal(
    resolveVerifiedRolePremise(
      modelOf(goFiles('*pushhttp.Gateway', 'reqSignedIn')),
      'POST /api/live/push/probealpha',
    ),
    undefined,
  )
})

// ---- 3. Ineligible sibling premise never shadows the operation's own premise ---------------------------------------

const TEAM_FILES: Files = {
  'pkg/api/api.go': [
    'package api',
    'func (hs *HTTPServer) registerRoutes(r Router) {',
    '\treqManager := mw.ReqOrgManager',
    '\treqOwner := mw.ReqOrgOwner',
    '\tr.Group("/api/teams", func(t RouteRegister) {',
    '\t\tt.Post("/:teamId/members", reqManager, wrap(hs.AddTeamMember))',
    '\t\tt.Delete("/:teamId", reqOwner, wrap(hs.DeleteTeam))',
    '\t})',
    '}',
  ].join('\n'),
  'pkg/api/team.go': [
    'package api',
    'func (hs *HTTPServer) AddTeamMember(c *Ctx) Response {',
    '\ths.store.AddMember(c.ParamsInt(":teamId"))',
    '\treturn JSON(200, nil)',
    '}',
    'func (hs *HTTPServer) DeleteTeam(c *Ctx) Response {',
    '\ths.store.DeleteTeam(c.ParamsInt(":teamId"))',
    '\treturn JSON(200, nil)',
    '}',
  ].join('\n'),
}

function probeRound(method: string, path: string): WitnessReplayRound {
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: 'probe_0',
    origin: 'http://app.test',
    method,
    pathAndQuery: path,
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: method === 'GET' ? null : '{"userId":"u_member_5521"}',
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{}',
    actor: 'org_member',
  })
  return {
    round: 0,
    factLog,
    mintLedger: [],
    victimCanary: 'canary',
    mutationCanary: null,
    arms: { attacker_probe: 'probe_0' },
    hops: [],
    capabilities: [],
    reboundEntityIds: 0,
  }
}
const teamReplay = (path: string) => ({
  operationKey: 'POST /api/teams/:teamId/members',
  attackerPersona: 'org_member',
  rounds: [probeRound('POST', path)],
})
const TEAM_REFS = { handlerRef: 'AddTeamMember', siblingRef: 'DeleteTeam' }

test('ineligible router sibling guard (short subject) falls back to the operation-own premise', () => {
  const root = repoOf(TEAM_FILES)
  try {
    const att = attestSiblingRolePremise(root, TEAM_REFS.handlerRef, TEAM_REFS.siblingRef, {
      operationKey: 'POST /api/teams/:id/members',
    })
    assert.ok(
      att.attested && att.premise.kind === 'whitebox_guard' && att.premise.scope === 'sibling',
      JSON.stringify(att),
    )
    const short = resolveHostRolePremises(
      TEAM_REFS,
      { repoRoot: root },
      teamReplay('/api/teams/7/members'),
      'intra_tenant_rbac_bfla',
    )
    assert.equal(short.routerSiblingGuard, undefined)
    const own = short.premises.find(p => p.kind === 'whitebox_guard')
    assert.ok(own, JSON.stringify(short.premises))
    assert.equal(own.requiredRole, 'manager')
    assert.equal(own.operationKey, 'POST /api/teams/:id/members')
    // Eligible twin: a non-self subject with entropy keeps the router sibling guard (the kernel re-validates it).
    const ok = resolveHostRolePremises(
      TEAM_REFS,
      { repoRoot: root },
      teamReplay('/api/teams/48213/members'),
      'intra_tenant_rbac_bfla',
    )
    assert.equal(ok.routerSiblingGuard?.requiredRole, 'owner')
    assert.deepEqual(ok.premises, [])
    // Non-RBAC oracle never falls back (0 FP).
    const idor = resolveHostRolePremises(
      TEAM_REFS,
      { repoRoot: root },
      teamReplay('/api/teams/7/members'),
      'idor',
    )
    assert.deepEqual(idor.premises, [])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('router sibling eligibility mirrors the kernel structural rules (read, role tier, subject entropy, self)', () => {
  const probes = [
    { pathTemplate: '/api/teams/:id/members', concretePath: '/api/teams/48213/members' },
  ]
  const base = {
    operationKey: 'POST /api/teams/:id/members',
    requiredRole: 'owner',
    actorSubject: 'org_member',
    probes,
  }
  assert.equal(routerSiblingPremiseEligible(base), true)
  assert.equal(
    routerSiblingPremiseEligible({ ...base, operationKey: 'GET /api/teams/:id/members' }),
    false,
  )
  assert.equal(routerSiblingPremiseEligible({ ...base, requiredRole: 'manager' }), false)
  assert.equal(routerSiblingPremiseEligible({ ...base, actorSubject: undefined }), false)
  assert.equal(routerSiblingPremiseEligible({ ...base, probes: [] }), false)
  const shortId = [
    { pathTemplate: '/api/teams/:id/members', concretePath: '/api/teams/42/members' },
  ]
  assert.equal(routerSiblingPremiseEligible({ ...base, probes: shortId }), false)
  const selfOnly = [{ pathTemplate: '/api/users/:id', concretePath: '/api/users/org_member' }]
  assert.equal(routerSiblingPremiseEligible({ ...base, probes: selfOnly }), false)
  const lowEntropy = [{ pathTemplate: '/api/teams/{slug}', concretePath: '/api/teams/abcdef' }]
  assert.equal(routerSiblingPremiseEligible({ ...base, probes: lowEntropy }), false)
})

// ---- 4. Witness replayer scoped-ledger mint guard ------------------------------------------------------------------

test('baseline mint choice keeps a valid recorded id over an invalid / empty fresh rebinding', () => {
  const rec = 'item_a_7741'
  const listing = (id: string) => JSON.stringify([{ id, name: 'alpha' }])
  assert.deepEqual(
    chooseBaselineMintId({ recordedId: rec, freshBody: listing(rec), rebound: ['42'] }),
    {
      id: rec,
      valid: true,
    },
  )
  for (const bad of ['', '42', 'ab', undefined])
    assert.deepEqual(
      chooseBaselineMintId({ recordedId: rec, freshBody: listing('42'), rebound: [bad, bad] }),
      {
        id: rec,
        valid: true,
      },
    )
  assert.equal(
    chooseBaselineMintId({
      recordedId: rec,
      freshBody: listing('item_a_9902'),
      rebound: ['', 'item_a_9902'],
    }).id,
    'item_a_9902',
  )
  // An empty recorded id never matches every body; with no valid candidate the raw choice is flagged invalid.
  assert.deepEqual(
    chooseBaselineMintId({ recordedId: '', freshBody: listing('42'), rebound: ['42'] }),
    {
      id: '42',
      valid: false,
    },
  )
})

test('baseline prelude fails closed and mints nothing when no candidate is a valid baseline id', () => {
  const listing = JSON.stringify([{ id: '42', name: 'alpha' }])
  const operationKey = 'GET /api/items/:id'
  for (const recordedId of ['', '42', 'ab'])
    for (const rebound of [['42'], ['', undefined], ['ab', '7']]) {
      const args = { recordedId, freshBody: listing, rebound, operationKey }
      assert.equal(chooseBaselineMintId(args).valid, false)
      const mint = resolveBaselineMintId(args)
      assert.ok(!mint.ok && mint.failureCode === 'victim_setup_failed', JSON.stringify(mint))
      assert.equal(mint.offendingKey, operationKey)
      assert.ok(!('id' in mint), 'an invalid raw choice never reaches the scoped-ledger mint')
    }
  assert.deepEqual(
    resolveBaselineMintId({
      recordedId: 'item_a_7741',
      freshBody: listing,
      rebound: ['42'],
      operationKey,
    }),
    { ok: true, id: 'item_a_7741' },
  )
})

test('a read-only prelude step never rebinds the id map; a write step still learns fresh ids', () => {
  const origin = 'http://127.0.0.1:9'
  const read = decodeTemplate({ origin, method: 'GET', path: '/api/parents', headers: {} })
  assert.equal(preludeStepLearnsIds(read), false)
  const write = decodeTemplate({
    origin,
    method: 'POST',
    path: '/api/parents',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'alpha' }),
  })
  assert.equal(preludeStepLearnsIds(write), true)
})

const TOKENS: Readonly<Record<string, string>> = { 'tok-a-1111': 'org-a', 'tok-b-2222': 'org-b' }
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-1111',
  org_b_owner: 'tok-b-2222',
}

function personasOf(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} owner)`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
  ])
}

/** Org-a item listing whose replayed reads swap the recorded row's id for a numeric one at the same JSON path. */
async function startItemsApp(t: {
  after: (fn: () => void | Promise<void>) => void
}): Promise<string> {
  let listReads = 0
  const server = createServer((req, res) => {
    const tenant = TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''] ?? null
    const url = new URL(req.url ?? '/', 'http://x')
    const json = (status: number, body: unknown) => {
      res.statusCode = status
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify(body))
    }
    if (!tenant) return json(401, { error: 'unauthorized' })
    if (url.pathname === '/api/items') {
      if (tenant !== 'org-a') return json(200, { items: [] })
      listReads += 1
      return json(200, {
        items: [{ id: listReads === 1 ? 'item_a_7741' : '42', title: 'Quarterly plan' }],
      })
    }
    if (url.pathname === '/api/items/item_a_7741')
      return json(200, { id: 'item_a_7741', title: 'Quarterly plan', owner: 'org-a' })
    return json(404, { error: 'no_route' })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

test('witness replayer keeps a valid scoped-ledger baseline mint when the fresh rebinding is numeric', async t => {
  const origin = await startItemsApp(t)
  let n = 0
  const transport: LiveChoreographTransport = async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, { method: req.method, headers })
    return {
      status: r.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
  const log = new HostFactLog()
  const record = async (exchangeId: string, persona: string, path: string) => {
    const res = await transport({ origin, method: 'GET', path, headers: {}, principalId: persona })
    log.recordExchange({
      exchangeId,
      origin,
      method: 'GET',
      pathAndQuery: path,
      status: res.status,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: persona,
    })
  }
  await record('src_list', 'org_a_owner', '/api/items')
  await record('src_probe', 'org_b_owner', '/api/items/item_a_7741')
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ['src_list', 'src_probe'],
    personas: personasOf(origin),
    transport,
  })
  assert.ok(replay.ok && replay.witnessMode === 'baseline_read', JSON.stringify(replay))
  for (const r of replay.rounds) {
    const mints = r.mintLedger.filter(m => m.purpose === 'victim_baseline_id')
    assert.ok(
      mints.length > 0 && mints.every(m => isValidBaselineId(m.canary)),
      JSON.stringify(mints),
    )
    assert.equal(r.victimCanary, 'item_a_7741')
    const probe = r.factLog.getExchange(r.arms.attacker_probe!)!
    assert.equal(probe.pathAndQuery, '/api/items/item_a_7741')
  }
})
