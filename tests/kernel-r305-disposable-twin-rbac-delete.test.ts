/**
 * @kernel C26-W2 (R3-05 lane): disposable twin-fixture privileged control for destructive intra-tenant RBAC REST DELETE.
 *
 *   - oracle pins (`tests/parity/corpus/r3-05-disposable-twin-rbac-delete-fp.json` `c26w2Pins`): the clean twin-fixture
 *     transcript confirms; cross-operation twin, unminted twin, and same-entity collision fail closed with explicit codes;
 *   - inline adversarial variants: attacker-minted / cross-tenant / pre-existing fixtures, a readback bound to the twin
 *     instead of the probe target, a non-elevated or same-credential control, and a target that survived the probe;
 *   - hermetic loopback (`executeVerifyFinding`): with a `RunEntityFactory`-shaped port the host deletes a freshly minted
 *     sibling (never the probe target) and the vulnerable app confirms while the enforced twin rejects in the kernel;
 *     without a mintable fixture the control fails closed unsent (`privileged_control_rejected`, 0 privileged DELETEs).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import type { WitnessEntityFactoryPort } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import type { VerifyTelemetryCounterEvent } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r3-05-disposable-twin-rbac-delete-fp.json',
)
const RBAC = 'intra_tenant_rbac_bfla'

// ------------------------------------------------------------------------------------------------
// Oracle-level fixture
// ------------------------------------------------------------------------------------------------

const O = 'http://127.0.0.1'
const T = 'prj_target_7c1d'
const W = 'prj_twin_9f3a'
type Who = 'admin' | 'member' | 'member2' | 'peerAdmin' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=c26w2-admin' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=c26w2-member' },
  },
  member2: {
    actorPersona: 'org-a:member2',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member2',
    requestHeaders: { cookie: 'sid=c26w2-member2' },
  },
  peerAdmin: {
    actorPersona: 'org-b:admin',
    actorTenant: 'org-b',
    actorRole: 'admin',
    credentialFingerprint: 'fp-peer-admin',
    requestHeaders: { cookie: 'sid=c26w2-peer-admin' },
  },
  anon: { actorPersona: null, actorTenant: null, actorRole: null },
}

function ex(
  exchangeId: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  responseJson?: unknown,
  requestBody?: unknown,
): Ex {
  return {
    exchangeId,
    seq,
    origin: O,
    method,
    path,
    status,
    ...PERSONA[who],
    ...(responseJson !== undefined
      ? { responseJson, responseBody: JSON.stringify(responseJson) }
      : {}),
    ...(requestBody !== undefined ? { requestBody } : {}),
  } as Ex
}

interface Knobs {
  readonly mintTargetBy?: Who
  readonly mintPrivBy?: Who | null
  readonly mintPath?: string
  readonly privPath?: string
  readonly privBy?: Who
  readonly privStatus?: number
  readonly readbackId?: string
  readonly afterStatus?: number
  readonly preexistingTarget?: boolean
}

/** Clean twin-fixture transcript (seq order = host order); knobs build the adversarial variants. */
function twinInput(k: Knobs = {}): IntraTenantRbacInput {
  const rb = k.readbackId ?? T
  const twinCollection = k.mintPath ?? '/api/projects'
  const rows: Ex[] = [
    k.preexistingTarget
      ? ex('list', 1, 'admin', 'GET', '/api/projects', 200, {
          items: [{ id: T, name: 'Q3 roadmap' }],
        })
      : ex(
          'mint_target',
          1,
          k.mintTargetBy ?? 'admin',
          'POST',
          '/api/projects',
          201,
          { id: T, name: 'Q3 roadmap' },
          {
            name: 'Q3 roadmap',
          },
        ),
    ...(k.mintPrivBy === null
      ? []
      : [
          ex(
            'mint_priv',
            2,
            k.mintPrivBy ?? 'admin',
            'POST',
            twinCollection,
            201,
            { id: W, name: 'Disposable twin' },
            {
              name: 'Disposable twin',
            },
          ),
        ]),
    ex(
      'priv',
      3,
      k.privBy ?? 'admin',
      'DELETE',
      k.privPath ?? `/api/projects/${W}`,
      k.privStatus ?? 200,
      {
        id: W,
        deleted: true,
      },
    ),
    ex('before', 4, 'admin', 'GET', `/api/projects/${rb}`, 200, { id: rb, name: 'Q3 roadmap' }),
    ex('anon_pre', 5, 'anon', 'DELETE', `/api/projects/${T}`, 401, { error: 'auth_required' }),
    ex('probe', 6, 'member', 'DELETE', `/api/projects/${T}`, 200, { id: T, deleted: true }),
    ex(
      'after',
      7,
      'admin',
      'GET',
      `/api/projects/${rb}`,
      k.afterStatus ?? 404,
      (k.afterStatus ?? 404) === 404 ? { error: 'not_found' } : { id: rb, name: 'Q3 roadmap' },
    ),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: true,
      operationKey: `DELETE /api/projects/${T}`,
      file: 'src/routes/projects.ts',
      line: 88,
      symbol: 'deleteProject',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_pre')],
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
  }
}

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}

function loadPins(): Pin[] {
  return (JSON.parse(readFileSync(CORPUS, 'utf8')) as { c26w2Pins: Pin[] }).c26w2Pins
}

test('@kernel c26w2 corpus pins: clean twin-fixture TP confirms; every rejecting FP pin fails closed with its code', () => {
  const pins = loadPins()
  assert.ok(pins.some(p => p.side === 'tp') && pins.filter(p => p.side === 'fp').length >= 3)
  for (const p of pins) {
    assert.equal(p.oracle, RBAC)
    const v = evaluateIntraTenantRbac(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.reason}`)
      assert.equal(v.evidence.readbackVerified, true, p.id)
    } else {
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  }
})

test('@kernel c26w2 corpus pins stay byte-equivalent to the in-test fixture builder', () => {
  const byId = new Map(loadPins().map(p => [p.id, p.input]))
  const expect: Record<string, IntraTenantRbacInput> = {
    'disposable-twin-rbac-delete-clean-tp': twinInput(),
    'disposable-twin-cross-operation-fp': twinInput({
      mintPath: '/api/teams',
      privPath: `/api/teams/${W}`,
    }),
    'disposable-twin-unminted-fp': twinInput({ mintPrivBy: null }),
    'disposable-twin-same-entity-collision-fp': twinInput({
      privPath: `/api/projects/${T}?purge=1`,
    }),
  }
  for (const [id, input] of Object.entries(expect)) {
    assert.deepEqual(JSON.parse(JSON.stringify(input)), byId.get(id), id)
  }
})

test('@kernel c26w2 adversarial twin variants fail closed (attestation, binding, role, custody)', () => {
  const code = (k: Knobs) => {
    const v = evaluateIntraTenantRbac(twinInput(k))
    assert.equal(v.confirmed, false, JSON.stringify(k))
    return v.rejectedBy
  }
  // Attestation: the probe target minted by the attacker itself, a peer-tenant twin, or a pre-existing target.
  assert.equal(code({ mintTargetBy: 'member' }), 'disposable_twin_unattested')
  assert.equal(code({ mintPrivBy: 'peerAdmin' }), 'disposable_twin_unattested')
  assert.equal(code({ preexistingTarget: true }), 'disposable_twin_unattested')
  // Cross-operation twin (different collection / template) even with a valid twin mint.
  assert.equal(
    code({ privPath: `/api/projects/${W}/archive` }),
    'disposable_twin_operation_mismatch',
  )
  // Same entity on a differently shaped path is a collision, never a twin.
  assert.equal(
    code({ privPath: `/api/projects/${T.toUpperCase()}` }),
    'disposable_twin_entity_collision',
  )
  // Readback custody bound to the twin instead of the probe target never proves the probe's delete.
  assert.notEqual(code({ readbackId: W }), null)
  // Target survived the probe (no state delta).
  assert.notEqual(code({ afterStatus: 200 }), null)
  // Privileged control must be elevated, distinct, and succeed.
  assert.equal(code({ privBy: 'member2' }), 'invalid_privileged_control')
  assert.equal(code({ privStatus: 403 }), 'invalid_privileged_control')
  const same = twinInput()
  const aliased = { ...same.privilegedControlExchange!, credentialFingerprint: 'fp-member' }
  const sameCred = {
    ...same,
    privilegedControlExchange: aliased,
    transcript: same.transcript!.map(r => (r.exchangeId === aliased.exchangeId ? aliased : r)),
  }
  assert.equal(
    evaluateIntraTenantRbac(sameCred).rejectedBy,
    'same_principal_credential_fingerprint',
  )
  // The clean twin still confirms (the variants above are the only change).
  assert.equal(evaluateIntraTenantRbac(twinInput()).confirmed, true)
})

// ------------------------------------------------------------------------------------------------
// Hermetic loopback: host choreography + kernel end to end
// ------------------------------------------------------------------------------------------------

type Rec = Record<string, unknown>
type Mode = 'vulnerable' | 'enforced'
type Ctx = { after: (fn: () => void | Promise<void>) => void }
const TOKEN: Readonly<Record<string, string>> = { t_hi: 'tok-hi', t_lo: 'tok-lo' }
interface Hit {
  readonly method: string
  readonly path: string
  readonly token: string
}

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** REST items collection: anyone in the tenant creates/reads; DELETE is admin-only when `enforced`. */
async function startApp(t: Ctx, mode: Mode): Promise<{ origin: string; hits: Hit[] }> {
  const hits: Hit[] = []
  const items: Array<{ id: string; name: string }> = []
  let seq = 7300
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const token = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      hits.push({ method, path: route, token })
      const m = /^\/api\/items(?:\/([^/]+))?$/.exec(route)
      if (!m) return reply(res, 404, { error: 'no_route' })
      if (token !== 'tok-hi' && token !== 'tok-lo')
        return reply(res, 401, { error: 'auth_required' })
      if (method === 'POST' && !m[1]) {
        const body = JSON.parse((await readBody(req)) || '{}') as Rec
        const item = { id: `itm_${(seq += 11)}`, name: String(body.name ?? '') }
        items.push(item)
        return reply(res, 201, item)
      }
      const found = items.find(i => i.id === m[1])
      if (!found) return reply(res, 404, { error: 'not_found' })
      if (method === 'GET') return reply(res, 200, found)
      if (method !== 'DELETE') return reply(res, 405, { error: 'method' })
      if (mode === 'enforced' && token !== 'tok-hi') return reply(res, 403, { error: 'forbidden' })
      items.splice(items.indexOf(found), 1)
      return reply(res, 200, { id: found.id, deleted: true })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return { origin: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`, hits }
}

function personas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: handle,
      tenantRef: 'tenant-1',
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['t_hi', mk('t_hi', 'owner')],
    ['t_lo', mk('t_lo', 'member')],
  ])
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
    return {
      status: r.status,
      exchangeId: `rp_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

function itemFactory(origin: string, mints: string[]): WitnessEntityFactoryPort {
  return {
    async mintAndBind(persona, kind, purpose, _planId, opts) {
      if (kind !== 'item' && kind !== 'items') return { ok: false, reasonCode: 'no_recipe' }
      const canary = opts.mintCanary(persona, purpose)
      const res = await opts.transport({
        origin,
        method: 'POST',
        path: '/api/items',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: `Disposable twin ${canary}` }),
        principalId: persona,
      })
      if (res.status < 200 || res.status >= 300)
        return { ok: false, reasonCode: 'create_failed', status: res.status }
      const id = String((JSON.parse(res.bodyText || '{}') as Rec).id)
      mints.push(id)
      return { ok: true, handle: { entityId: id, canary, createExchangeId: res.exchangeId } }
    },
  }
}

async function runDelete(t: Ctx, mode: Mode, withFactory: boolean) {
  const app = await startApp(t, mode)
  const log = new HostFactLog()
  const send = transport()
  const ids: string[] = []
  let created = ''
  const steps: Array<[string, string, (id: string) => string, unknown?]> = [
    ['t_hi', 'POST', () => '/api/items', { name: 'Quarterly roadmap review' }],
    ['t_hi', 'GET', id => `/api/items/${id}`],
    ['t_lo', 'DELETE', id => `/api/items/${id}`],
  ]
  for (const [persona, method, path, body] of steps) {
    const raw = body === undefined ? undefined : JSON.stringify(body)
    const headers: Record<string, string> = raw ? { 'content-type': 'application/json' } : {}
    const p = path(created)
    const res = await send({
      origin: app.origin,
      method,
      path: p,
      headers,
      ...(raw ? { body: raw } : {}),
      principalId: persona,
    })
    const id = `rec_${ids.length}`
    log.recordExchange({
      exchangeId: id,
      origin: app.origin,
      method,
      pathAndQuery: p,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: raw ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: persona,
    })
    ids.push(id)
    if (!created) created = String((JSON.parse(res.bodyText || '{}') as Rec).id)
  }
  const recorded = app.hits.length
  const mints: string[] = []
  const counters: VerifyTelemetryCounterEvent[] = []
  const out = await executeVerifyFinding(
    { exchangeIds: ids, terminalExchangeId: ids.at(-1)!, oracle: RBAC },
    {
      factLog: log,
      personas: personas(app.origin),
      transport: transport(),
      privilegedPersona: 't_hi',
      emit: (ev: { type: string }) => {
        if (ev.type === 'swarm.verify_finding.telemetry_counter')
          counters.push(ev as VerifyTelemetryCounterEvent)
      },
      hostRolePremises: [
        {
          kind: 'whitebox_guard',
          hostVerified: true,
          operationKey: 'DELETE /api/items/:id',
          file: 'src/routes/items.ts',
          line: 41,
          symbol: 'deleteItem',
          guardPattern: 'RoleGuard(admin)',
          requiredRole: 'admin',
          scope: 'target',
        },
      ],
      ...(withFactory ? { entityFactory: itemFactory(app.origin, mints) } : {}),
    } as Parameters<typeof executeVerifyFinding>[1],
  )
  return { out, replayHits: app.hits.slice(recorded), mints, counters }
}

test('@kernel c26w2 loopback: host deletes a minted disposable twin; vulnerable confirms, enforced rejects (0 FP)', async t => {
  const leaky = await runDelete(t, 'vulnerable', true)
  assert.equal(leaky.out.verified, true, JSON.stringify(leaky.out))
  const privDeletes = leaky.replayHits.filter(h => h.method === 'DELETE' && h.token === 'tok-hi')
  assert.ok(privDeletes.length >= 1, 'privileged twin DELETE sent')
  for (const d of privDeletes) {
    assert.ok(
      leaky.mints.some(id => d.path.endsWith(`/${id}`)),
      `privileged DELETE ${d.path} targets a minted twin`,
    )
  }
  const probeDeletes = leaky.replayHits.filter(h => h.method === 'DELETE' && h.token === 'tok-lo')
  for (const d of probeDeletes)
    assert.ok(!leaky.mints.some(id => d.path.endsWith(`/${id}`)), 'probe never hits the twin')
  assert.ok(leaky.counters.some(c => c.counter.endsWith('priv_control_delete_disposable_twin')))

  const twin = await runDelete(t, 'enforced', true)
  assert.equal(twin.out.verified, false, JSON.stringify(twin.out))
  assert.match(JSON.stringify(twin.out), new RegExp(`kernel:${RBAC}`))
})

test('@kernel c26w2 loopback: without a mintable twin fixture the privileged DELETE fails closed unsent', async t => {
  for (const mode of ['vulnerable', 'enforced'] as const) {
    const res = await runDelete(t, mode, false)
    assert.equal(res.out.verified, false, JSON.stringify(res.out))
    assert.match(JSON.stringify(res.out), /privileged_control_rejected/)
    assert.equal(
      res.replayHits.filter(h => h.method === 'DELETE' && h.token === 'tok-hi').length,
      0,
    )
  }
})
