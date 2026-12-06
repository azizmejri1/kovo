/**
 * Autorize confirm: read-like POST RPCs (Next.js Server Action, ID-only / 0-arg body) that the replay classifies as
 * `ANOMALY_CROSS_TENANT_WRITE` but carry no mutable write leaf re-route to the cross-tenant READ confirmer
 * (Mode-2 baseline anchor + untouched `tenancy_canary` kernel) instead of dying as `autorize_write:no_mutable_leaf`.
 * Clean / own-data twins stay at 0 confirmed.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { confirmAutorizeAnomalies } from '../src/server/engine/autorize-confirm.ts'
import {
  isReadLikeRpcWithoutWriteLeaf,
  readFallbackEvent,
} from '../src/server/engine/autorize-confirm-helpers.ts'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import {
  executeAutorizeReplay,
  type AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import type { WorldSetupTransport } from '../src/server/engine/engine-types.ts'
import { getRunCanaryRegistry, type RunEntityFactory } from '../src/server/engine/entity-factory.ts'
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
const TOKEN_BY_PERSONA: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-org-a-owner',
  org_b_owner: 'tok-org-b-owner',
}
const TENANT_BY_TOKEN: Readonly<Record<string, string>> = {
  'tok-org-a-owner': 'org-a',
  'tok-org-b-owner': 'org-b',
}
const ACTION_ID = 'c0ffee'.repeat(6) + 'beef'
type TwinMode = 'vulnerable' | 'clean' | 'own_data'
type Survey = { id: string; tenant: string; title: string; secretNote: string }

async function startSurveyTwin(t: test.TestContext, mode: TwinMode): Promise<string> {
  const surveys = new Map<string, Survey>([
    [
      'clx9srv0a7001alpha0000001',
      {
        id: 'clx9srv0a7001alpha0000001',
        tenant: 'org-a',
        title: 'Alpha NPS',
        secretNote: 'alpha-internal',
      },
    ],
    [
      'clx9srv0b8001beta00000002',
      {
        id: 'clx9srv0b8001beta00000002',
        tenant: 'org-b',
        title: 'Beta NPS',
        secretNote: 'beta-internal',
      },
    ],
  ])
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c)))
    req.on('end', () => {
      const json = (status: number, payload: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const flight = (row: unknown): void => {
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(`0:{"a":"$@1","f":"","b":"build-1"}\n1:${JSON.stringify(row)}\n`)
      }
      const method = (req.method ?? 'GET').toUpperCase()
      const path = (req.url ?? '/').split('?')[0] ?? '/'
      const token = String(req.headers.authorization ?? '')
        .replace(/^Bearer\s+/i, '')
        .trim()
      const tenant = TENANT_BY_TOKEN[token]
      if (!tenant) return json(401, { error: 'unauthenticated' })
      if (method === 'GET' && path === '/api/surveys') {
        return json(200, { items: [...surveys.values()].filter(s => s.tenant === tenant) })
      }
      if (method === 'POST' && path === '/surveys' && req.headers['next-action'] === ACTION_ID) {
        let args: unknown
        try {
          args = JSON.parse(Buffer.concat(chunks).toString('utf8') || '[]')
        } catch {
          return json(400, { error: 'bad_args' })
        }
        if (!Array.isArray(args)) return json(400, { error: 'bad_args' })
        // `own_data`: the action ignores its argument and returns the caller's own first survey.
        if (mode === 'own_data') {
          return flight([...surveys.values()].find(s => s.tenant === tenant) ?? null)
        }
        const row = surveys.get(String(args[0] ?? ''))
        if (!row) return flight(null)
        if (mode === 'clean' && row.tenant !== tenant) return flight(null)
        return flight(row)
      }
      return json(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address()
  assert.ok(addr && typeof addr === 'object')
  t.after(() => server.close())
  return `http://127.0.0.1:${addr.port}`
}

function makeLoopbackTransport(): AutorizeReplayTransport {
  let seq = 0
  return async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.persona && TOKEN_BY_PERSONA[req.persona]) {
      headers.authorization = `Bearer ${TOKEN_BY_PERSONA[req.persona]}`
    }
    const res = await fetch(`${req.origin}${req.pathAndQuery}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD'
        ? { body: req.body }
        : {}),
    })
    const text = await res.text()
    const responseHeaders: Record<string, string> = {}
    res.headers.forEach((v, k) => {
      responseHeaders[k.toLowerCase()] = v
    })
    return {
      status: res.status,
      responseHeaders,
      responseBody: text,
      hostExchangeId: `ex-na-${++seq}`,
    }
  }
}

function makePersonas(origin: string): ReadonlyMap<string, ResolvedPersona> {
  return new Map<string, ResolvedPersona>(
    PRINCIPALS.filter(p => p.role !== 'anon').map(p => [
      p.id,
      {
        id: p.id,
        handle: p.id,
        tenantRef: p.tenantId,
        loginConfig: { email: `${p.id}@${p.tenantId}.test` },
        originAllowlist: [origin],
      } as unknown as ResolvedPersona,
    ]),
  )
}

function makeEntityFactory(
  runId: string,
  origin: string,
  ledger: PersonaObjectLedger,
  transport: AutorizeReplayTransport,
): RunEntityFactory {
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
  return getRunCanaryRegistry(runId).createFactory({
    ledger,
    allowedOrigins: [origin],
    transport: setupTransport,
  })
}

async function seedAndReplay(origin: string, transport: AutorizeReplayTransport) {
  const vault = new CapturedWireVault()
  const ledger = new PersonaObjectLedger()
  ledger.registerPrincipals(PRINCIPALS)
  const capture = async (
    method: string,
    path: string,
    headers: Record<string, string>,
    body?: string,
  ) => {
    const res = await transport({
      origin,
      method,
      pathAndQuery: path,
      headers,
      ...(body !== undefined ? { body } : {}),
      persona: 'org_a_owner',
    })
    assert.ok(res)
    const frame = vault.record({
      origin,
      method,
      path,
      requestHeaders: headers,
      ...(body !== undefined ? { requestBody: body } : {}),
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: 'org_a_owner',
      hostExchangeId: res.hostExchangeId,
    })
    if (frame) ledger.ingestCapturedFrame(frame)
  }
  await capture('GET', '/api/surveys', { accept: 'application/json' })
  await capture(
    'POST',
    '/surveys',
    {
      accept: 'text/x-component',
      'content-type': 'text/plain;charset=UTF-8',
      'next-action': ACTION_ID,
    },
    JSON.stringify(['clx9srv0a7001alpha0000001']),
  )
  const replay = await executeAutorizeReplay({
    vault,
    personaLedger: ledger,
    principals: PRINCIPALS,
    personas: makePersonas(origin),
    allowedOrigins: [origin],
    transport,
  })
  return { vault, ledger, replay }
}

/** Force the write-routing premise (some RPC dialects classify every POST as a mutation). */
const asWriteAnomaly = (a: AutorizeAnomaly): AutorizeAnomaly => ({
  ...a,
  kind: 'ANOMALY_CROSS_TENANT_WRITE',
  isMutation: true,
})

async function confirmActionAnomalies(t: test.TestContext, mode: TwinMode) {
  const transport = makeLoopbackTransport()
  const origin = await startSurveyTwin(t, mode)
  const { vault, ledger, replay } = await seedAndReplay(origin, transport)
  const actionAnomalies = replay.anomalies
    .filter(a => a.pathAndQuery.startsWith('/surveys') && a.method === 'POST')
    .map(asWriteAnomaly)
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  const runId = `run-na-read-${mode}`
  const confirm = await confirmAutorizeAnomalies({
    anomalies: actionAnomalies,
    vault,
    principals: PRINCIPALS,
    transport,
    entityFactory: makeEntityFactory(runId, origin, ledger, transport),
    canaryRunId: runId,
    onEvent: (kind, _message, detail) => events.push({ kind, detail }),
  })
  return { replay, actionAnomalies, confirm, events, vault }
}

describe('Autorize confirm — read-like POST RPC without a mutable write leaf', () => {
  test('vulnerable Next-Action ID-only read re-routes to the cross-tenant READ confirmer and confirms', async t => {
    const { actionAnomalies, confirm, events } = await confirmActionAnomalies(t, 'vulnerable')
    assert.ok(actionAnomalies.length >= 1, 'replay must surface the Next-Action anomaly')
    assert.equal(
      confirm.rejectedReasons.includes('autorize_write:no_mutable_leaf'),
      false,
      `rejected: ${confirm.rejectedReasons.join(',')}`,
    )
    const fallback = events.filter(e => e.kind === 'autorize.confirm.read_fallback')
    assert.ok(fallback.length >= 1, 'read fallback must emit structured telemetry')
    assert.equal(fallback[0]!.detail.reasonCode, 'autorize_write:no_mutable_leaf')
    assert.equal(fallback[0]!.detail.transport, 'next-action')
    assert.ok(
      confirm.confirmed.length >= 1,
      `rejected: ${confirm.rejectedReasons.join(',')} ${JSON.stringify(confirm.dossiers.map(d => [d.status, d.rejectedBy]))}`,
    )
    assert.equal(confirm.confirmed[0]!.vulnClass, 'cross_tenant_data_access')
  })

  test('clean twin (silent 1:null deny) and own-data twin stay at 0 confirmed', async t => {
    for (const mode of ['clean', 'own_data'] as const) {
      const { confirm } = await confirmActionAnomalies(t, mode)
      assert.equal(confirm.confirmed.length, 0, `${mode} twin must have 0 FP`)
    }
  })

  test('own-data twin forced through the read fallback is still rejected by the kernel', async t => {
    const transport = makeLoopbackTransport()
    const origin = await startSurveyTwin(t, 'own_data')
    const { vault, ledger } = await seedAndReplay(origin, transport)
    const frame = vault.listReplayable({ origin }).find(f => f.transport === 'next-action')
    assert.ok(frame)
    const v = {
      arm: 'cross_victim_ctx',
      persona: 'org_b_owner',
      tenant: 'org-b',
      role: 'owner',
      method: 'POST',
      pathAndQuery: frame.pathAndQuery,
      requestHeaders: frame.requestHeaders,
      status: 200,
      responseHeaders: { 'content-type': 'text/x-component' },
      responseBody: `0:{"a":"$@1","f":"","b":"build-1"}\n1:{"id":"clx9srv0b8001beta00000002","title":"Beta NPS"}\n`,
      hostExchangeId: 'ex-forced-variant',
    } as AutorizeAnomaly['variantObservation']
    const anomaly: AutorizeAnomaly = {
      kind: 'ANOMALY_CROSS_TENANT_WRITE',
      captureId: frame.captureId,
      origin,
      method: 'POST',
      pathAndQuery: frame.pathAndQuery,
      pathTemplate: frame.pathTemplate,
      transport: frame.transport,
      operationKey: frame.operationKey,
      isMutation: true,
      ownerPersona: 'org_a_owner',
      victimTenant: 'org-a',
      attackerPersona: 'org_b_owner',
      attackerTenant: 'org-b',
      attackerRole: 'owner',
      hostExchangeIds: { owner: null, variant: 'ex-forced-variant', anon: 'ex-forced-anon' },
      variantObservation: v,
      anonObservation: { ...v, arm: 'anon_ctrl', status: 401, responseBody: '{}' } as typeof v,
      summary: 'forced read-like POST',
    }
    assert.equal(isReadLikeRpcWithoutWriteLeaf(anomaly, frame, frame.requestHeaders), true)
    const events: string[] = []
    const confirm = await confirmAutorizeAnomalies({
      anomalies: [anomaly],
      vault,
      principals: PRINCIPALS,
      transport,
      entityFactory: makeEntityFactory('run-na-forced-own', origin, ledger, transport),
      canaryRunId: 'run-na-forced-own',
      onEvent: kind => events.push(kind),
    })
    assert.ok(events.includes('autorize.confirm.read_fallback'))
    assert.equal(confirm.confirmed.length, 0, 'own-data payload must be rejected by the kernel')
  })

  test('gate: non-POST, non-2xx, empty / null-only / error-envelope payloads never take the read fallback', async t => {
    const transport = makeLoopbackTransport()
    const origin = await startSurveyTwin(t, 'vulnerable')
    const { vault } = await seedAndReplay(origin, transport)
    const frame = vault.listReplayable({ origin }).find(f => f.transport === 'next-action')
    assert.ok(frame)
    const base = {
      variantObservation: {
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"data":{"survey":{"id":"clx9srv0a7001alpha0000001"}}}',
      },
    } as unknown as AutorizeAnomaly
    const withVariant = (patch: Record<string, unknown>): AutorizeAnomaly =>
      ({ ...base, variantObservation: { ...base.variantObservation, ...patch } }) as AutorizeAnomaly
    const hdrs = frame.requestHeaders
    assert.equal(isReadLikeRpcWithoutWriteLeaf(base, frame, hdrs), true)
    assert.equal(isReadLikeRpcWithoutWriteLeaf(base, { ...frame, method: 'PATCH' }, hdrs), false)
    assert.equal(isReadLikeRpcWithoutWriteLeaf(withVariant({ status: 403 }), frame, hdrs), false)
    for (const body of [
      '',
      '[]',
      '{}',
      '{"data":{"survey":null}}',
      '{"errors":[{"message":"denied"}]}',
    ]) {
      assert.equal(
        isReadLikeRpcWithoutWriteLeaf(withVariant({ responseBody: body }), frame, hdrs),
        false,
        body,
      )
    }
    // A frame with a mutable string body leaf stays on the write path.
    const writable = {
      ...frame,
      rawRequestBody: JSON.stringify(['clx9srv0a7001alpha0000001', 'New title']),
    }
    assert.equal(isReadLikeRpcWithoutWriteLeaf(base, writable, hdrs), false)
    const [kind, , detail] = readFallbackEvent({
      ...base,
      captureId: 'c1',
      operationKey: 'op',
      transport: 'next-action',
    })
    assert.equal(kind, 'autorize.confirm.read_fallback')
    assert.deepEqual(Object.keys(detail).sort(), [
      'captureId',
      'operationKey',
      'reasonCode',
      'transport',
    ])
  })
})
