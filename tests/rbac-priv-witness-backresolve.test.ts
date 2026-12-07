/**
 * Setup-free RBAC privileged-witness back-resolve (hermetic loopback app, `intra_tenant_rbac_bfla`).
 *
 *   - only the low-ranked probe is cited; an UNCITED earlier same-op 2xx exchange of a same-tenant higher-ranked
 *     persona becomes the privileged control -> `rbac_setup_free` plan, verified on the vulnerable app;
 *   - with no recorded privileged exchange at all, the explicit RBAC oracle picks the higher-ranked same-tenant persona
 *     from the run's persona topology;
 *   - equal/lower-rank, unknown-rank, cross-tenant, and protocol-error uncited exchanges stay fail-closed
 *     (`no_victim_setup`, never a privileged control); the enforced twin never verifies (0 FP).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  isFailure,
  planTrace,
  type ReplayTraceInput,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Mode = 'vulnerable' | 'enforced'
type Ctx = { after: (fn: () => void | Promise<void>) => void }

const GQL = '/api/gql'
const RBAC = 'intra_tenant_rbac_bfla'
const OP = `POST ${GQL}#gql:mutation:updateSetting`
const UPDATE =
  'mutation UpdateSetting($input: SettingInput!) { updateSetting(data: $input) { id label } }'
const TOKEN: Readonly<Record<string, string>> = {
  t_hi: 'tok-hi',
  t_lo: 'tok-lo',
  t_peer: 'tok-peer',
  t_view: 'tok-view',
  t_far: 'tok-far',
}
/** Tokens the enforced twin allows (the higher-ranked personas of both tenants). */
const ALLOWED = new Set(['tok-hi', 'tok-far'])

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}
const gqlError = (code: string) => ({
  data: null,
  errors: [{ message: code, extensions: { code } }],
})

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Loopback app: one role-gated GraphQL settings mutation; `deny` tokens always get a FORBIDDEN envelope. */
async function startApp(t: Ctx, mode: Mode, deny: ReadonlySet<string> = new Set()) {
  const hits: string[] = []
  const setting = { id: 'set_q7m3x1', label: 'Initial workspace setting label' }
  const server = createServer((req, res) => {
    void (async () => {
      const token = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      hits.push(token)
      const raw = await readBody(req)
      if (req.url !== GQL || req.method !== 'POST') return reply(res, 404, { error: 'no_route' })
      if (!Object.values(TOKEN).includes(token)) return reply(res, 200, gqlError('UNAUTHENTICATED'))
      if (deny.has(token) || (mode === 'enforced' && !ALLOWED.has(token)))
        return reply(res, 200, gqlError('FORBIDDEN'))
      const body = JSON.parse(raw || '{}') as Rec
      if (!String(body.query ?? '').includes('updateSetting('))
        return reply(res, 200, { data: { setting: { ...setting } } })
      const input = ((body.variables ?? {}) as Rec).input as Rec
      setting.label = String(input?.label ?? setting.label)
      return reply(res, 200, { data: { updateSetting: { ...setting } } })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return { origin: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`, hits }
}

type PersonaSpec = Readonly<Record<string, { privilege?: string; tenant?: string }>>
const DEFAULT_TOPOLOGY: PersonaSpec = {
  t_hi: { privilege: 'owner' },
  t_lo: { privilege: 'member' },
}

function personas(origin: string, spec: PersonaSpec): Map<string, ResolvedPersona> {
  const out = new Map<string, ResolvedPersona>()
  for (const [handle, p] of Object.entries(spec))
    out.set(handle, {
      id: `p_${handle}`,
      handle,
      roleLabel: handle,
      tenantRef: p.tenant ?? 'tenant-1',
      ...(p.privilege ? { privilege: p.privilege } : {}),
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: TOKEN[handle]!,
      canaryMarkers: [],
    } as ResolvedPersona)
  return out
}

function transport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const bodyText = await r.text()
    return {
      status: r.status,
      exchangeId: `rp_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText,
    }
  }
}

const READ = 'query Setting { setting { id label } }'

/** Records one settings update per actor (`read:<persona>`: a settings read); the LAST one is the cited probe. */
async function record(
  log: HostFactLog,
  origin: string,
  actors: readonly string[],
): Promise<string[]> {
  const send = transport()
  const ids: string[] = []
  for (const [i, actor] of actors.entries()) {
    const persona = actor.replace(/^read:/, '')
    const write = { query: UPDATE, variables: { input: { label: `Renamed setting ${i}` } } }
    const body = JSON.stringify(actor === persona ? write : { query: READ })
    const headers = { 'content-type': 'application/json' }
    const res = await send({
      origin,
      method: 'POST',
      path: GQL,
      headers,
      body,
      principalId: persona,
    })
    const id = `rec_${i}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: 'POST',
      pathAndQuery: GQL,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: persona,
    })
    ids.push(id)
  }
  return ids
}

interface Scenario {
  readonly actors: readonly string[]
  readonly spec?: PersonaSpec
  readonly oracle?: string | null
  readonly deny?: readonly string[]
}

async function planOf(t: Ctx, s: Scenario) {
  const app = await startApp(t, 'vulnerable', new Set((s.deny ?? []).map(h => TOKEN[h]!)))
  const log = new HostFactLog()
  const ids = await record(log, app.origin, s.actors)
  const input: ReplayTraceInput = {
    sourceLog: log,
    exchangeIds: [ids.at(-1)!],
    terminalExchangeId: ids.at(-1)!,
    ...(s.oracle === null ? {} : { oracle: s.oracle ?? RBAC }),
    personas: personas(app.origin, s.spec ?? DEFAULT_TOPOLOGY),
    transport: transport(),
  }
  return planTrace(input)
}

const premise = {
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey: OP,
  file: 'src/resolvers/settings.resolver.ts',
  line: 14,
  symbol: 'mutateSetting',
  guardPattern: 'RoleGuard(admin)',
  requiredRole: 'admin',
  scope: 'target',
} as const

async function verify(t: Ctx, mode: Mode, actors: readonly string[]) {
  const app = await startApp(t, mode)
  const log = new HostFactLog()
  const ids = await record(log, app.origin, actors)
  return executeVerifyFinding(
    { exchangeIds: [ids.at(-1)!], terminalExchangeId: ids.at(-1)!, oracle: RBAC },
    {
      factLog: log,
      personas: personas(app.origin, DEFAULT_TOPOLOGY),
      transport: transport(),
      hostRolePremises: [premise],
    },
  )
}

test('uncited same-tenant higher-rank same-op exchange back-resolves the privileged control', async t => {
  const plan = await planOf(t, { actors: ['t_hi', 't_lo'] })
  assert.ok(!isFailure(plan), JSON.stringify(plan))
  assert.equal(plan.witnessMode, 'rbac_setup_free')
  assert.equal(plan.privilegedPersona, 't_hi')
  const unset = await planOf(t, { actors: ['t_hi', 't_lo'], oracle: null })
  assert.ok(!isFailure(unset), JSON.stringify(unset))
  assert.equal(unset.privilegedPersona, 't_hi')
})

test('back-resolved privileged control verifies the vulnerable app; enforced twin never verifies (0 FP)', async t => {
  const leaky = await verify(t, 'vulnerable', ['t_hi', 'read:t_hi', 't_lo'])
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  const twin = await verify(t, 'enforced', ['t_hi', 'read:t_hi', 't_lo'])
  assert.equal(twin.verified, false, JSON.stringify(twin))
})

test('explicit RBAC oracle picks the higher-rank same-tenant persona from the run topology', async t => {
  const plan = await planOf(t, { actors: ['t_lo'] })
  assert.ok(!isFailure(plan), JSON.stringify(plan))
  assert.equal(plan.witnessMode, 'rbac_setup_free')
  assert.equal(plan.privilegedPersona, 't_hi')
  const unset = await planOf(t, { actors: ['t_lo'], oracle: null })
  assert.ok(isFailure(unset), JSON.stringify(unset))
  assert.equal(unset.failureCode, 'no_victim_setup')
})

const FAIL_CLOSED: ReadonlyArray<readonly [string, Scenario]> = [
  [
    'equal rank',
    {
      actors: ['t_peer', 't_lo'],
      spec: { t_peer: { privilege: 'member' }, t_lo: { privilege: 'member' } },
    },
  ],
  [
    'lower rank',
    {
      actors: ['t_view', 't_lo'],
      spec: { t_view: { privilege: 'viewer' }, t_lo: { privilege: 'member' } },
    },
  ],
  ['unknown rank', { actors: ['t_hi', 't_lo'], spec: { t_hi: {}, t_lo: {} } }],
  [
    'unknown terminal rank',
    { actors: ['t_hi', 't_lo'], spec: { t_hi: { privilege: 'owner' }, t_lo: {} } },
  ],
  [
    'cross tenant',
    {
      actors: ['t_far', 't_lo'],
      spec: { t_far: { privilege: 'owner', tenant: 'tenant-2' }, t_lo: { privilege: 'member' } },
    },
  ],
  [
    'protocol error envelope (unset oracle)',
    { actors: ['t_hi', 't_lo'], oracle: null, deny: ['t_hi'] },
  ],
]

for (const [label, scenario] of FAIL_CLOSED)
  test(`uncited ${label} exchange stays fail-closed (no privileged control)`, async t => {
    const plan = await planOf(t, scenario)
    assert.ok(isFailure(plan), JSON.stringify(plan))
    assert.equal(plan.failureCode, 'no_victim_setup')
  })
