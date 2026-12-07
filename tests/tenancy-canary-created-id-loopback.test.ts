/**
 * R3-05 W10 loopback @kernel: non-echoing victim setup creates through the real `verify_finding` settlement.
 *
 * A 127.0.0.1:0 server whose `POST /api/groups` only returns `{groupId, message}` (the canary stays in the request).
 * The vulnerable twin serves `GET /api/groups/:id` to any authenticated tenant; `settleKernelVerdict` binds the created
 * id structurally and confirms the cross-tenant read (CWE-639). Clean twins (tenant-checked read, anonymous-readable read, bearer-key share
 * read, probe of a different object) must never confirm.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import { buildFactLogFromRecordedExchanges } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { WitnessReplaySuccess } from '../src/server/verify/compiler/trace-witness-plan.ts'
import type { HostCanaryMintRecord } from '../src/server/verify/inline/live-tenancy-verifier.ts'

type Twin = 'vulnerable' | 'tenant_checked' | 'anon_readable' | 'bearer_key' | 'other_object'
const TENANT = { org_a_owner: 'org-a', org_b_owner: 'org-b' } as const
type PersonaKey = keyof typeof TENANT
const BEARER: Readonly<Record<PersonaKey, string>> = {
  org_a_owner: 'w10-created-id-bearer-org-a-4b7e19c2d05f',
  org_b_owner: 'w10-created-id-bearer-org-b-8d3a60f1e92c',
}
const CANARY = 'kovo_tc_5d2f8a1c7e3b49d6a0f4c8e2b6d1a937'

interface Row {
  readonly id: number
  readonly key: string
  readonly org: string
  readonly name: string
}

function startServer(twin: Twin): Promise<Server> {
  const rows: Row[] = [
    { id: 1, key: 'k_attacker_owned_01', org: 'org-b', name: 'attacker-own-group' },
  ]
  const orgOf = (req: IncomingMessage): string | null => {
    const auth = req.headers.authorization ?? ''
    const hit = (Object.keys(BEARER) as PersonaKey[]).find(p => auth === `Bearer ${BEARER[p]}`)
    return hit ? TENANT[hit] : null
  }
  const send = (res: ServerResponse, status: number, body: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  }
  return new Promise(resolve => {
    const server = createServer((req, res) => {
      let raw = ''
      req.on('data', c => {
        raw += String(c)
      })
      req.on('end', () => {
        const org = orgOf(req)
        const url = new URL(req.url ?? '/', 'http://127.0.0.1')
        const base = twin === 'bearer_key' ? '/api/shares' : '/api/groups'
        if (req.method === 'POST' && url.pathname === base) {
          if (!org) return send(res, 401, { error: 'unauthorized' })
          const row = {
            id: rows.length + 7,
            key: `k_${rows.length}_Zq81xLm4Tf`,
            org,
            name: String(JSON.parse(raw).name),
          }
          rows.push(row)
          return send(
            res,
            201,
            twin === 'bearer_key'
              ? { key: row.key, deleteKey: `d_${row.id}`, id: row.id, url: `${base}/${row.key}` }
              : { groupId: row.id, message: 'created' },
          )
        }
        const m =
          req.method === 'GET' ? url.pathname.match(/^\/api\/(?:groups|shares)\/([^/]+)$/) : null
        if (!m) return send(res, 404, { error: 'not_found' })
        const row = rows.find(r => (twin === 'bearer_key' ? r.key : String(r.id)) === m[1])
        const publicRead = twin === 'anon_readable' || twin === 'bearer_key'
        if (!org && !publicRead) return send(res, 401, { error: 'unauthorized' })
        if (!row || (twin === 'tenant_checked' && row.org !== org))
          return send(res, 404, { error: 'not_found' })
        return send(res, 200, { id: row.id, orgId: row.org, name: row.name })
      })
    })
    server.listen(0, '127.0.0.1', () => resolve(server))
  })
}

function personas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `owner (${TENANT[handle]})`,
    tenantRef: TENANT[handle],
    privilege: 'owner',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: BEARER[handle],
    canaryMarkers: [],
  })
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', mk('org_a_owner')],
    ['org_b_owner', mk('org_b_owner')],
  ])
}

async function runTwin(twin: Twin) {
  const server = await startServer(twin)
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const recorded: RecordedRequestExchange[] = []
  const call = async (
    persona: PersonaKey | null,
    method: string,
    pathAndQuery: string,
    json?: unknown,
  ) => {
    const requestHeaders: Record<string, string> = {
      accept: 'application/json',
      ...(json === undefined ? {} : { 'content-type': 'application/json' }),
      ...(persona ? { authorization: `Bearer ${BEARER[persona]}` } : {}),
    }
    const requestBody = json === undefined ? undefined : JSON.stringify(json)
    const res = await fetch(origin + pathAndQuery, {
      method,
      headers: requestHeaders,
      ...(requestBody ? { body: requestBody } : {}),
    })
    const responseBody = await res.text()
    const exchangeId = `ex_${recorded.length + 1}`
    recorded.push({
      exchangeId,
      origin,
      method,
      pathAndQuery,
      ...(persona ? { persona } : {}),
      requestHeaders,
      ...(requestBody ? { requestBody, requestJson: json } : {}),
      status: res.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody,
      responseJson: JSON.parse(responseBody) as unknown,
      timestampMs: recorded.length * 10,
    })
    return { exchangeId, json: JSON.parse(responseBody) as Record<string, unknown> }
  }
  try {
    const base = twin === 'bearer_key' ? '/api/shares' : '/api/groups'
    const setup = await call('org_a_owner', 'POST', base, { name: CANARY })
    const created = String(twin === 'bearer_key' ? setup.json.key : setup.json.groupId)
    const target = twin === 'other_object' ? `${base}/1` : `${base}/${created}`
    const probe = await call('org_b_owner', 'GET', target)
    const anon = await call(null, 'GET', target)
    const ps = personas(origin)
    const ledger: HostCanaryMintRecord[] = [
      {
        canary: CANARY,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
        mintedSeq: 1,
      },
    ]
    const replay: WitnessReplaySuccess = {
      ok: true,
      mode: 'read',
      witnessMode: 'victim_seed',
      operationKey: `GET ${base}/{id}`,
      transport: 'rest',
      terminal: { origin, method: 'GET', pathAndQuery: target },
      attackerPersona: 'org_b_owner',
      victimPersona: 'org_a_owner',
      privilegedPersona: null,
      rounds: [
        {
          round: 0,
          factLog: buildFactLogFromRecordedExchanges(recorded, ps),
          mintLedger: ledger,
          victimCanary: CANARY,
          mutationCanary: null,
          arms: {
            victim_setup: setup.exchangeId,
            attacker_probe: probe.exchangeId,
            anon_control: anon.exchangeId,
          },
          hops: [],
          capabilities: [],
          reboundEntityIds: 0,
        },
      ],
    }
    return {
      settled: settleKernelVerdict({ replay, personas: ps, oracle: 'tenancy_canary' }),
      setup,
      probe,
      anon,
    }
  } finally {
    await new Promise<void>(r => server.close(() => r()))
  }
}

test('created-id loopback: a non-echoing victim create confirms a cross-tenant read via the created id', async () => {
  const { settled, setup, probe, anon } = await runTwin('vulnerable')
  assert.equal(
    settled.verified,
    true,
    settled.verified ? '' : `${settled.failureCode}: ${settled.reason}`,
  )
  if (!settled.verified) return
  assert.equal(settled.oracleId, 'tenancy_canary')
  assert.equal(settled.vulnClass, 'cross_tenant_data_access')
  const blob = JSON.stringify(settled)
  for (const id of [setup.exchangeId, probe.exchangeId, anon.exchangeId])
    assert.ok(blob.includes(id), `cites ${id}`)
})

for (const [twin, codes] of [
  ['tenant_checked', ['probe_not_ok_or_empty_data']],
  ['anon_readable', ['public_route_or_anon_canary_leak']],
  [
    'bearer_key',
    [
      'victim_object_binding_missing',
      'public_route_or_anon_canary_leak',
      'victim_anchor_public_or_shared',
    ],
  ],
  ['other_object', ['canary_absent_from_probe_data']],
] as const) {
  test(`created-id loopback clean twin "${twin}" never confirms`, async () => {
    const { settled } = await runTwin(twin)
    assert.equal(settled.verified, false, `${twin} must stay rejected`)
    if (settled.verified) return
    assert.ok(
      codes.some(c => `${settled.failureCode} ${settled.reason}`.includes(c)),
      `${twin}: ${settled.failureCode}: ${settled.reason}`,
    )
  })
}
