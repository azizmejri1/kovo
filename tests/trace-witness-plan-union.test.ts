/**
 * C31-W0 immutable `TracePlan` discriminated union (defensive control-vs-variant QA):
 *   1. every `witnessMode` arm (`victim_seed`, `factory_seed`, `baseline_read`, `secondary_fk_write`,
 *      `rbac_setup_free`) composes into a frozen plan carrying ONLY its own non-nullable payload;
 *   2. the replay mode is resolved once at composition (Mode 2 read-only, Mode 3 write-only fail closed);
 *   3. a seeded plan built by the real planner is frozen and replays cleanly against a hermetic loopback app:
 *      the vulnerable twin confirms, the tenant-checked clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { FactorySeedPlan } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import type {
  BaselineReadPlan,
  SecondaryFkWriteModePlan,
} from '../src/server/verify/compiler/trace-witness-modes.ts'
import { composeTracePlan } from '../src/server/verify/compiler/trace-witness-plan-mode.ts'
import type {
  TracePlan,
  TracePlanArm,
  TracePlanDraft,
  TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan-types.ts'
import { isFailure, planTrace } from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  replayTraceWithHostCanaries,
  type WitnessReplaysExecutedEvent,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const TENANT = { org_a_owner: 'org-a', org_b_owner: 'org-b' } as const
type Handle = keyof typeof TENANT
const TOKEN: Readonly<Record<Handle, string>> = {
  org_a_owner: 'union-bearer-a-6c1f0e93b27d4a58',
  org_b_owner: 'union-bearer-b-9e47a21cd5f03b86',
}

function personas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: Handle): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `owner (${TENANT[handle]})`,
    tenantRef: TENANT[handle],
    privilege: 'owner',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: TOKEN[handle],
    canaryMarkers: [],
  })
  return new Map((Object.keys(TENANT) as Handle[]).map(h => [h, mk(h)]))
}

// ---------------------------------------------------------------------------------------------------------------------
// 1-2. Arm composition: frozen, payload-exclusive, mode resolved once.
// ---------------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:49611'
let seq = 0
function step(persona: string, method: string, path: string, body?: string): TraceStep {
  seq += 1
  const headers: Record<string, string> =
    body !== undefined ? { 'content-type': 'application/json' } : {}
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method,
    path,
    headers,
    ...(body !== undefined ? { body } : {}),
  })
  const fact = {
    seq,
    exchangeId: `ex_${seq}`,
    method,
    url: `${ORIGIN}${path}`,
    origin: ORIGIN,
    pathAndQuery: path,
    status: 200,
    requestHeaders: headers,
    rawRequestBody: body ?? null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"ok":true}',
    actor: persona,
  } as unknown as TraceStep['fact']
  return { fact, persona, tpl }
}

const NO_AUX = { auxCredMints: [], stepCredBindings: new Map() }
const draftOf = (terminal: TraceStep, victimPersona = 'org_a_owner'): TracePlanDraft => ({
  terminal,
  hops: [],
  prelude: [],
  readback: null,
  victimPersona,
  privilegedPersona: null,
  anonKeepsMutation: false,
  hopCredentialBindings: [],
  seedSlots: new Map(),
})
const PAYLOAD_KEYS = ['anchor', 'factorySeed', 'baselineRead', 'secondaryFk'] as const

function anchorPlan(victimBaseline: TraceStep) {
  return { victimBaseline, attackerBaseline: null, attBindings: [], stripHeaders: [] }
}

test('every witnessMode arm composes a frozen plan carrying only its own non-nullable payload', () => {
  const ps = { personas: personas(ORIGIN) }
  const read = step('org_b_owner', 'GET', '/api/docs/doc_4b1e9a7c20')
  const write = step('org_b_owner', 'PATCH', '/api/docs/doc_4b1e9a7c20', '{"title":"draft notes"}')
  const listing = step('org_a_owner', 'GET', '/api/docs')
  const setup = step('org_a_owner', 'POST', '/api/docs', '{"title":"victim board notes"}')
  const factorySeed: FactorySeedPlan = {
    victimPersona: 'org_a_owner',
    kindHints: ['doc'],
    targetValue: 'doc_4b1e9a7c20',
    targetSlot: 'path.2',
  }
  const baselineRead: BaselineReadPlan = {
    ...anchorPlan(listing),
    baselineId: 'doc_4b1e9a7c20',
    baselineIdPath: '/0/id',
  }
  const secondaryFk: SecondaryFkWriteModePlan = {
    ...anchorPlan(listing),
    victimFkId: 'fld_7d20c4e18a',
    victimFkPath: '/0/id',
    fkField: 'folderId',
    ownFkSlotPath: null,
    readback: null,
    anchorKind: 'own_id',
    requiresRscUpgrade: false,
  }
  const cases: ReadonlyArray<[TracePlanArm, TraceStep, string, (p: TracePlan) => unknown]> = [
    [{ witnessMode: 'victim_seed', anchor: setup }, write, 'anchor', p => p.anchor],
    [{ witnessMode: 'factory_seed', factorySeed }, write, 'factorySeed', p => p.factorySeed],
    [{ witnessMode: 'baseline_read', baselineRead }, read, 'baselineRead', p => p.baselineRead],
    [{ witnessMode: 'secondary_fk_write', secondaryFk }, write, 'secondaryFk', p => p.secondaryFk],
    [{ witnessMode: 'rbac_setup_free' }, write, '', () => null],
  ]
  const seen = new Set<string>()
  for (const [arm, terminal, payloadKey, payloadOf] of cases) {
    const baseMode = terminal.tpl.decoded.isReadOperation ? 'read' : 'write'
    const plan = composeTracePlan(draftOf(terminal), arm, NO_AUX, baseMode, ps)
    seen.add(plan.witnessMode)
    assert.equal(plan.witnessMode, arm.witnessMode)
    assert.ok(Object.isFrozen(plan), `${arm.witnessMode} plan is immutable`)
    assert.throws(() => {
      ;(plan as { mode: string }).mode = 'delete'
    }, TypeError)
    for (const k of PAYLOAD_KEYS) {
      if (k === payloadKey) assert.ok(payloadOf(plan), `${arm.witnessMode} carries ${k}`)
      else assert.ok(!(k in plan), `${arm.witnessMode} never carries ${k}`)
    }
    assert.equal(plan.terminal, terminal)
    assert.deepEqual(plan.auxCredMints, [])
  }
  assert.equal(seen.size, 5, 'all five witnessMode arms are exercised')
})

test('replay mode resolves once at composition; Mode 2 / Mode 3 mode invariants fail closed', () => {
  const ps = { personas: personas(ORIGIN) }
  const idOnly = step('org_b_owner', 'POST', '/api/docs/doc_9a3c7e5b12/archive')
  const seeded = { witnessMode: 'victim_seed', anchor: idOnly } as const
  const cross = composeTracePlan(draftOf(idOnly), seeded, NO_AUX, 'write', ps)
  assert.equal(cross.mode, 'delete', 'cross-tenant id-only write settles delete at plan time')
  const rbac = composeTracePlan(
    draftOf(idOnly),
    { witnessMode: 'rbac_setup_free' },
    NO_AUX,
    'write',
    ps,
  )
  assert.equal(rbac.mode, 'write', 'setup-free RBAC keeps the write lane')
  const listing = step('org_a_owner', 'GET', '/api/docs')
  const baselineRead = { ...anchorPlan(listing), baselineId: 'doc_1', baselineIdPath: null }
  assert.throws(
    () =>
      composeTracePlan(
        draftOf(idOnly),
        { witnessMode: 'baseline_read', baselineRead },
        NO_AUX,
        'write',
        ps,
      ),
    /baseline_read witness plan requires a read-mode terminal/,
  )
  const secondaryFk: SecondaryFkWriteModePlan = {
    ...anchorPlan(listing),
    victimFkId: 'fld_1',
    victimFkPath: null,
    fkField: 'folderId',
    ownFkSlotPath: null,
    readback: null,
    anchorKind: 'own_id',
    requiresRscUpgrade: false,
  }
  assert.throws(
    () =>
      composeTracePlan(
        draftOf(idOnly),
        { witnessMode: 'secondary_fk_write', secondaryFk },
        NO_AUX,
        'read',
        ps,
      ),
    /secondary_fk_write witness plan requires a write-mode terminal/,
  )
})

// ---------------------------------------------------------------------------------------------------------------------
// 3. Real planner + replayer on a hermetic loopback docs app (vulnerable twin vs tenant-checked clean twin).
// ---------------------------------------------------------------------------------------------------------------------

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

async function startDocsApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  twin: 'vulnerable' | 'clean',
): Promise<string> {
  const docs = new Map<string, { tenant: string; title: string }>()
  let next = 7100
  const tenantOf = (req: IncomingMessage): string | null => {
    const auth = String(req.headers.authorization ?? '')
    const hit = (Object.keys(TOKEN) as Handle[]).find(h => auth === `Bearer ${TOKEN[h]}`)
    return hit ? TENANT[hit] : null
  }
  const server = createServer((req, res) => {
    void (async () => {
      const tenant = tenantOf(req)
      if (!tenant) return reply(res, 401, { error: 'unauthenticated' })
      const parts = (req.url ?? '/').split('?')[0]!.split('/').filter(Boolean)
      if (req.method === 'POST' && parts.join('/') === 'api/docs') {
        const body = JSON.parse((await readBody(req)) || '{}') as { title?: string }
        const id = `doc_${(next += 1)}`
        docs.set(id, { tenant, title: String(body.title ?? '') })
        return reply(res, 201, { id, title: body.title })
      }
      const id = parts[0] === 'api' && parts[1] === 'docs' ? parts[2] : undefined
      const doc = id ? docs.get(id) : undefined
      if (req.method === 'GET' && id && doc) {
        if (twin === 'clean' && doc.tenant !== tenant)
          return reply(res, 404, { error: 'not found' })
        return reply(res, 200, { id, title: doc.title })
      }
      return reply(res, 404, { error: 'not found' })
    })()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  assert.ok(addr && typeof addr === 'object')
  return `http://127.0.0.1:${addr.port}`
}

function transportOf(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? TOKEN[req.principalId as Handle] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

async function record(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  s: { origin: string; persona: Handle; method: string; path: string; body?: string },
): Promise<{ exchangeId: string; bodyText: string }> {
  const headers: Record<string, string> =
    s.body !== undefined ? { 'content-type': 'application/json' } : {}
  const body = s.body !== undefined ? { body: s.body } : {}
  const req = { origin: s.origin, method: s.method, path: s.path, headers, ...body }
  const res = await transport({ ...req, principalId: s.persona })
  const exchangeId = `src_${res.exchangeId}`
  log.recordExchange({
    exchangeId,
    origin: s.origin,
    method: s.method,
    pathAndQuery: s.path,
    status: res.status,
    requestHeaders: headers,
    rawRequestBody: s.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: s.persona,
  })
  return { exchangeId, bodyText: res.bodyText ?? '' }
}

test('victim_seed arm: planner builds a frozen seeded plan that replays cleanly (vulnerable confirms, clean twin 0 FP)', async t => {
  for (const twin of ['vulnerable', 'clean'] as const) {
    const origin = await startDocsApp(t, twin)
    const transport = transportOf()
    const log = new HostFactLog()
    const ps = personas(origin)
    const created = await record(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: '/api/docs',
      body: JSON.stringify({ title: 'victim quarterly board notes' }),
    })
    const docId = (JSON.parse(created.bodyText) as { id: string }).id
    const probe = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'GET',
      path: `/api/docs/${docId}`,
    })
    const input = {
      sourceLog: log,
      exchangeIds: [created.exchangeId, probe.exchangeId],
      personas: ps,
      transport,
      oracle: 'tenancy_canary',
    }
    const plan = planTrace(input)
    assert.ok(!isFailure(plan), JSON.stringify(plan))
    assert.equal(plan.witnessMode, 'victim_seed')
    assert.equal(plan.mode, 'read')
    assert.ok(Object.isFrozen(plan), 'the planner emits an immutable plan arm')
    if (plan.witnessMode === 'victim_seed')
      assert.equal(plan.anchor.fact.exchangeId, created.exchangeId, 'anchor is the victim create')
    const events: WitnessReplaysExecutedEvent[] = []
    const replay = await replayTraceWithHostCanaries({ ...input, emit: e => events.push(e) })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.witnessMode, 'victim_seed', 'reported AuthZ witness mode is unchanged')
    assert.equal(events[0]?.witnessMode, 'victim_seed')
    assert.equal(replay.rounds.length, 2)
    const verdict = settleKernelVerdict({ replay, personas: ps })
    assert.equal(verdict.verified, twin === 'vulnerable', `${twin}: ${JSON.stringify(verdict)}`)
  }
})
