/**
 * Matrix-sweep (`v10.matrix_sweep` pre-swarm autorize confirmer) seed / anchor slot parity with the `v9.option7` witness
 * factory seed, on a nested `/api/environments/:environmentId/contacts/:contactId` loopback twin (soft-404 detail reads):
 *   - vulnerable cross-tenant contact read: the minted victim contact is the rebound target slot -> confirmed;
 *   - clean tenant-isolated twin (same anomalies, server flipped before confirmation) -> 0 FP;
 *   - no contact recipe: a parent `environment` is never minted into the contact slot (no fruitless kernel attempt);
 *   - endpoint that never projects the seeded field: skipped before any attacker probe.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { confirmAutorizeAnomalies } from '../src/server/engine/autorize-confirm.ts'
import {
  executeAutorizeReplay,
  type AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import {
  bindBaselineProbe,
  restPathTargetSlot,
  seedKindHints,
} from '../src/server/engine/autorize-seed-binding.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import type { WorldSetupTransport } from '../src/server/engine/engine-types.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'anon',
    tenantId: 'public',
    role: 'anon',
    privilegeTier: 'anon',
    authState: 'unverified',
    multiTenant: false,
  },
]
const TOKEN: Readonly<Record<string, string>> = { org_a_owner: 'tok-a', org_b_owner: 'tok-b' }
const TENANT_BY_TOKEN: Readonly<Record<string, string>> = { 'tok-a': 'org-a', 'tok-b': 'org-b' }
const ENV_A = 'cenva1x9k2m4q7'
const ENV_B = 'cenvb5r8t1w3z6'
const CONTACT_A = 'cct0a7h2j9l4n1'

interface TwinOpts {
  /** `true` = GET detail serves any authenticated tenant (cross-tenant read); flippable before confirmation. */
  vulnerable: boolean
  /** Detail read projects the seeded `name` field. */
  readonly projectsName: boolean
}

interface Sent {
  readonly persona: string
  readonly method: string
  readonly path: string
}

async function startContactsTwin(t: test.TestContext, opts: TwinOpts) {
  let next = 100
  const envs = new Map([
    [ENV_A, 'org-a'],
    [ENV_B, 'org-b'],
  ])
  const contacts = new Map([
    [CONTACT_A, { id: CONTACT_A, environmentId: ENV_A, name: 'Initial Contact' }],
  ])
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c)))
    req.on('end', () => {
      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const tenant =
        TENANT_BY_TOKEN[String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')]
      if (!tenant) return send(401, { error: 'unauthenticated' })
      const method = (req.method ?? 'GET').toUpperCase()
      const path = (req.url ?? '/').split('?')[0] ?? '/'
      const body = () =>
        JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as { name?: string }
      if (method === 'POST' && path === '/api/environments') {
        const id = `cenvn${++next}x8q2w`
        envs.set(id, tenant)
        return send(201, { id, name: body().name ?? 'env' })
      }
      const create = /^\/api\/environments\/([^/]+)\/contacts$/.exec(path)
      if (method === 'POST' && create) {
        if (envs.get(create[1]!) !== tenant) return send(403, { error: 'forbidden' })
        const id = `cctn${++next}p3k7v`
        const row = { id, environmentId: create[1]!, name: body().name ?? 'contact' }
        contacts.set(id, row)
        return send(201, row)
      }
      const detail = /^\/api\/environments\/([^/]+)\/contacts\/([^/]+)$/.exec(path)
      if (method === 'GET' && detail) {
        const row = contacts.get(detail[2]!)
        // Soft 404 (Next.js page shape): an unknown contact still renders 200 with empty data.
        if (!row) return send(200, { data: null })
        if (!opts.vulnerable && envs.get(row.environmentId) !== tenant)
          return send(403, { error: 'forbidden' })
        const data = opts.projectsName ? row : { id: row.id, environmentId: row.environmentId }
        return send(200, { data })
      }
      return send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

function loopback(sent: Sent[]): AutorizeReplayTransport {
  let seq = 0
  return async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.persona && TOKEN[req.persona]) headers.authorization = `Bearer ${TOKEN[req.persona]}`
    sent.push({ persona: req.persona ?? 'anon', method: req.method, path: req.pathAndQuery })
    const res = await fetch(`${req.origin}${req.pathAndQuery}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}),
    })
    const responseHeaders: Record<string, string> = {}
    res.headers.forEach((v, k) => {
      responseHeaders[k.toLowerCase()] = v
    })
    return {
      status: res.status,
      responseHeaders,
      responseBody: await res.text(),
      hostExchangeId: `ex-ssp-${++seq}`,
    }
  }
}

function personas(origin: string): ReadonlyMap<string, ResolvedPersona> {
  return new Map(
    PRINCIPALS.filter(p => p.role !== 'anon').map(p => [
      p.id,
      {
        id: p.id,
        handle: p.id,
        tenantRef: p.tenantId,
        originAllowlist: [origin],
      } as unknown as ResolvedPersona,
    ]),
  )
}

/** Capture victim (org-a) traffic, replay the autorize matrix, then confirm through the untouched kernel. */
async function runSweep(
  t: test.TestContext,
  opts: {
    readonly captureContactCreate: boolean
    readonly projectsName: boolean
    readonly flipCleanBeforeConfirm: boolean
  },
) {
  const twin: TwinOpts = { vulnerable: true, projectsName: opts.projectsName }
  const origin = await startContactsTwin(t, twin)
  const sent: Sent[] = []
  const transport = loopback(sent)
  const vault = new CapturedWireVault()
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  const capture = async (method: string, path: string, body?: string) => {
    const requestHeaders: Record<string, string> = {
      accept: 'application/json',
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    }
    const res = await transport({
      origin,
      method,
      pathAndQuery: path,
      headers: requestHeaders,
      ...(body !== undefined ? { body } : {}),
      persona: 'org_a_owner',
    })
    assert.ok(res)
    const frame = vault.record({
      origin,
      method,
      path,
      requestHeaders,
      ...(body !== undefined ? { requestBody: body } : {}),
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: 'org_a_owner',
      hostExchangeId: res.hostExchangeId,
    })
    if (frame) ledger.ingestCapturedFrame(frame)
  }
  await capture('POST', '/api/environments', JSON.stringify({ name: 'Seed Environment Name' }))
  if (opts.captureContactCreate) {
    await capture(
      'POST',
      `/api/environments/${ENV_A}/contacts`,
      JSON.stringify({ name: 'Seed Contact Name' }),
    )
  }
  await capture('GET', `/api/environments/${ENV_A}/contacts/${CONTACT_A}`)
  const replay = await executeAutorizeReplay({
    vault,
    personaLedger: ledger,
    principals: PRINCIPALS,
    personas: personas(origin),
    allowedOrigins: [origin],
    transport,
  })
  assert.ok(
    replay.anomalies.some(a => a.kind === 'ANOMALY_CROSS_TENANT_READ'),
    'vulnerable replay must surface the cross-tenant contact read anomaly',
  )
  if (opts.flipCleanBeforeConfirm) twin.vulnerable = false
  const runId = `run-ssp-${Math.random().toString(36).slice(2)}`
  const setupTransport: WorldSetupTransport = async req => {
    const res = await transport({
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.path,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(req.principalId ? { persona: req.principalId } : {}),
    })
    if (!res) return { status: 0, exchangeId: '', headers: {}, bodyText: '' }
    return {
      status: res.status,
      exchangeId: res.hostExchangeId,
      headers: res.responseHeaders,
      bodyText: res.responseBody,
    }
  }
  const entityFactory = getRunCanaryRegistry(runId).createFactory({
    ledger,
    allowedOrigins: [origin],
    transport: setupTransport,
  })
  const confirmFrom = sent.length
  const confirm = await confirmAutorizeAnomalies({
    anomalies: replay.anomalies,
    vault,
    principals: PRINCIPALS,
    transport,
    entityFactory,
    canaryRunId: runId,
  })
  return { confirm, confirmSent: sent.slice(confirmFrom), vault }
}

/** A minted environment id (`cenvn…`) probed in the contact slot: the parent-kind rebind that can only miss the canary. */
const envIdInContactSlot = (sent: readonly Sent[]): boolean =>
  sent.some(s => /\/contacts\/cenvn/.test(s.path))

describe('matrix sweep seed / anchor slot parity with witness factory seed', () => {
  test('vulnerable cross-tenant contact read confirms on the minted, rebound victim contact', async t => {
    const { confirm, confirmSent } = await runSweep(t, {
      captureContactCreate: true,
      projectsName: true,
      flipCleanBeforeConfirm: false,
    })
    assert.equal(confirm.confirmed.length, 1, `rejected=${confirm.rejectedReasons.join(',')}`)
    const hit = confirm.confirmed[0]!
    assert.equal(hit.oracleId, 'tenancy_canary')
    assert.equal(hit.vulnClass, 'cross_tenant_data_access')
    assert.match(hit.path, new RegExp(`^/api/environments/${ENV_A}/contacts/cctn\\d+p3k7v$`))
    assert.ok(
      !envIdInContactSlot(confirmSent),
      'a parent environment id must never be rebound into the contact slot',
    )
  })

  test('clean tenant-isolated twin rejects the same anomalies with 0 FP', async t => {
    const { confirm } = await runSweep(t, {
      captureContactCreate: true,
      projectsName: true,
      flipCleanBeforeConfirm: true,
    })
    assert.equal(confirm.confirmed.length, 0, 'clean twin must produce 0 FP')
  })

  test('no contact recipe: parent environment is not minted into the contact slot (no fruitless canary sweep)', async t => {
    for (const flip of [false, true]) {
      const { confirm, confirmSent } = await runSweep(t, {
        captureContactCreate: false,
        projectsName: true,
        flipCleanBeforeConfirm: flip,
      })
      assert.ok(
        !envIdInContactSlot(confirmSent),
        'a parent environment id must never be rebound into the contact slot',
      )
      assert.ok(
        !confirm.rejectedReasons.includes('tenancy_canary:canary_absent_from_probe_data'),
        `unbound probe reached the kernel: ${confirm.rejectedReasons.join(',')}`,
      )
      if (flip) assert.equal(confirm.confirmed.length, 0, 'clean twin must produce 0 FP')
    }
  })

  test('endpoint that never projects the seeded field is skipped before any attacker probe', async t => {
    const { confirm, confirmSent } = await runSweep(t, {
      captureContactCreate: true,
      projectsName: false,
      flipCleanBeforeConfirm: false,
    })
    assert.equal(confirm.confirmed.length, 0)
    assert.ok(
      confirm.rejectedReasons.includes('autorize_cross_tenant:victim_readback_lacks_canary'),
      `expected structured skip, got ${confirm.rejectedReasons.join(',')}`,
    )
    assert.ok(
      !confirm.rejectedReasons.includes('tenancy_canary:canary_absent_from_probe_data'),
      'no fruitless kernel attempt',
    )
    const minted = confirmSent.findIndex(s => s.method === 'POST' && s.path.endsWith('/contacts'))
    assert.ok(minted >= 0, 'victim contact must still be minted')
    assert.ok(
      !confirmSent
        .slice(minted)
        .some(
          s => s.persona === 'org_b_owner' && s.method === 'GET' && /\/contacts\/cctn/.test(s.path),
        ),
      'attacker probe must not be sent against the unprojected seed',
    )
  })

  test('target-slot resolution and Mode-2 baseline binding stay kind-consistent', () => {
    const vault = new CapturedWireVault()
    const origin = 'http://twin.test'
    const record = (path: string, body: unknown) =>
      vault.record({
        origin,
        method: 'GET',
        path,
        requestHeaders: { accept: 'application/json' },
        responseStatus: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify(body),
        personaLabel: 'org_a_owner',
        hostExchangeId: `ex-unit-${path}`,
      })!
    const detail = record(`/api/environments/${ENV_A}/contacts/${CONTACT_A}`, {
      id: CONTACT_A,
      environmentId: ENV_A,
    })
    const contactsList = record(`/api/environments/${ENV_A}/contacts`, [{ id: 'cct9z8y7x6w5v4' }])
    const envList = record('/api/environments', [{ id: ENV_B }])
    assert.deepEqual(restPathTargetSlot(detail), { value: CONTACT_A, kind: 'contact' })
    assert.deepEqual(seedKindHints(detail), ['contact'])
    const hdrs = { accept: 'application/json' }
    const listRead = (ids: readonly string[]) => ({
      status: 200,
      responseJson: ids.map(id => ({ id })),
    })
    assert.deepEqual(
      bindBaselineProbe(detail, contactsList, listRead([CONTACT_A, 'cct9z8y7x6w5v4']), hdrs),
      {
        ok: true,
        victimId: CONTACT_A,
      },
    )
    const rebound = bindBaselineProbe(detail, contactsList, listRead(['cct9z8y7x6w5v4']), hdrs)
    assert.ok(rebound.ok)
    assert.equal(rebound.victimId, 'cct9z8y7x6w5v4')
    assert.equal(
      rebound.probeReq?.pathAndQuery,
      `/api/environments/${ENV_A}/contacts/cct9z8y7x6w5v4`,
    )
    assert.deepEqual(
      bindBaselineProbe(detail, envList, listRead([ENV_B]), hdrs),
      { ok: false, reason: 'anchor_unbound_to_target' },
      'unrelated list id never binds the probe',
    )
    assert.deepEqual(
      bindBaselineProbe(detail, contactsList, { status: 403, responseJson: null }, hdrs),
      {
        ok: false,
        reason: 'anchor_missing_id',
      },
    )
  })
})
