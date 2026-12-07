/**
 * Unified host Flight projection, direct victim-scoped `RSC: 1` readback synthesis, and the decoupled delete readback pair.
 *
 *   (a) a deep App Router RSC page (> 300 props, element depth 30) keeps the canary-bearing record; a page past
 *       `maxCollectedProps` projects ONLY its anchor-bearing subtree when the host passes anchors (else fails closed);
 *   (b) a Server Action delete terminal with ZERO recorded HTML page `GET` synthesizes a victim-scoped `GET` readback on
 *       the action page, re-templating the attacker's tenant scope segment to the victim's (`RSC: 1` upgrade required);
 *   (c) delete mode never pairs a victim `POST` create anchor as `beforeRead`: the canary-echoing page read pairs
 *       `readback_before` -> `readback_after`, while the owner anchor stays decoupled;
 *   (d) the decoupled pair still rejects a clean twin whose cross-tenant action is denied `403` (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { RSC_FLIGHT_PROJECTION_BUDGETS } from '../src/server/run-safety-budgets.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { TracePlan, TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  isSynthesizedRscReadback,
  ownerArmOf,
  resolveWitnessReplayMode,
  rscFactCarries,
  withRoundRscJson,
} from '../src/server/verify/compiler/trace-witness-rsc-anchor.ts'
import { needsRscReadbackUpgrade } from '../src/server/verify/compiler/trace-witness-rsc-readback.ts'
import { selectWitnessReadback } from '../src/server/verify/compiler/trace-witness-victim-resolve.ts'
import { mintHostTenancyCanary } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  evaluateLiveTenancyOrRbac,
  type HostCanaryMintRecord,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { pickTenancyReadbackPair } from '../src/server/verify/inline/live-tenancy-write-readback.ts'
import { projectRscFlightProps } from '../src/server/verify/inline/rsc-flight-projection.ts'

const ORIGIN = 'http://127.0.0.1:49411'
const ACTION_ID = 'ab12'.repeat(10)
const FLIGHT = { 'content-type': 'text/x-component' }
const TENANT = { org_a_owner: 'org-a', org_b_owner: 'org-b' } as const
type PersonaKey = keyof typeof TENANT
const RECORD_ID = 'rec_victim_7d41c9'

/** Deep RSC page: a `depth`-level layout chain ending at the canary record, plus `siblings` unrelated list items. */
function deepPage(depth: number, siblings: number, canary: string): string {
  let node: unknown = ['$', 'article', 'r', { recordId: RECORD_ID, title: canary }]
  for (let i = depth - 1; i > 0; i -= 1)
    node = ['$', 'section', `l${i}`, { className: `layer-${i}`, children: node }]
  const items = Array.from({ length: siblings }, (_, i) => [
    '$',
    'li',
    `k${i}`,
    { label: `item-${i}` },
  ])
  return `0:${JSON.stringify(['$', 'main', null, { className: 'page', children: [items, node] }])}\n`
}

test('(a) deep RSC page (> 300 props, depth 30) projects the canary-bearing record', () => {
  const canary = mintHostTenancyCanary('org_a_owner')
  const body = deepPage(30, 320, canary)
  const out = projectRscFlightProps(FLIGHT, body)
  assert.ok(out, 'raised budgets project a deep settings page')
  assert.ok(out.rscProps.length > 300)
  assert.ok(out.rscProps.some(p => p.title === canary && p.recordId === RECORD_ID))
})

test('(a) over-cap page keeps ONLY the anchor-bearing subtree when anchors are given', () => {
  const canary = mintHostTenancyCanary('org_a_owner')
  const body = deepPage(30, RSC_FLIGHT_PROJECTION_BUDGETS.maxCollectedProps + 50, canary)
  const counters: string[] = []
  assert.equal(
    projectRscFlightProps(FLIGHT, body, c => counters.push(c)),
    undefined,
  )
  assert.deepEqual(counters, ['verify.witness_replay.rsc_flight_projection_truncated'])
  const guided = projectRscFlightProps(FLIGHT, body, c => counters.push(c), { anchors: [canary] })
  assert.ok(guided, 'anchor-guided retention keeps the target record')
  assert.deepEqual(counters.slice(1), [
    'verify.witness_replay.rsc_flight_projection_anchor_retained',
  ])
  assert.ok(guided.rscProps.length <= RSC_FLIGHT_PROJECTION_BUDGETS.maxCollectedProps)
  assert.ok(guided.rscProps.some(p => p.title === canary))
  assert.ok(
    guided.rscProps.some(p => p.className === 'layer-1'),
    'ancestor chain retained',
  )
  assert.ok(!guided.rscProps.some(p => p.label === 'item-0'), 'unrelated siblings dropped')
  const missing = projectRscFlightProps(FLIGHT, body, undefined, { anchors: ['kovo_absent_9f'] })
  assert.equal(missing, undefined, 'no anchor-bearing subtree still fails closed')
  assert.ok(rscFactCarries({ responseHeaders: FLIGHT, rawResponseBody: body }, canary))
})

test('(a) host fact ingress populates responseJson.rscProps from the guided projection', () => {
  const canary = mintHostTenancyCanary('org_a_owner')
  const body = deepPage(12, RSC_FLIGHT_PROJECTION_BUDGETS.maxCollectedProps + 10, canary)
  const ex = { exchangeId: 'e1', origin: ORIGIN, method: 'GET', pathAndQuery: '/settings' }
  const rec = { ...ex, status: 200, responseHeaders: FLIGHT, responseBody: body, timestampMs: 1 }
  const [out] = withRoundRscJson({ victimCanary: canary, mintLedger: [] }, [
    rec as RecordedRequestExchange,
  ])
  const json = out?.responseJson as { rscProps: Record<string, unknown>[] }
  assert.ok(json.rscProps.some(p => p.title === canary))
})

let seq = 0
function step(
  persona: string,
  method: string,
  path: string,
  o: { headers?: Record<string, string>; body?: string; status?: number; res?: unknown } = {},
): TraceStep {
  seq += 1
  const headers = o.headers ?? {}
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method,
    path,
    headers,
    ...(o.body !== undefined ? { body: o.body } : {}),
  })
  const fact = {
    seq,
    exchangeId: `ex_${seq}`,
    method,
    url: `${ORIGIN}${path}`,
    origin: ORIGIN,
    pathAndQuery: path,
    status: o.status ?? 200,
    requestHeaders: headers,
    rawRequestBody: o.body ?? null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: o.res === undefined ? null : JSON.stringify(o.res),
    actor: persona,
    actorRole: null,
    actorTenant: null,
    sameSite: null,
    oobCallbacks: [],
    durationMs: 1,
  } as unknown as HostExchangeFact
  return { fact, persona, tpl }
}

test('(b) next-action delete with ZERO prior HTML GET synthesizes a victim-scoped RSC readback', () => {
  const setup = step('org_a_owner', 'POST', '/api/v1/surveys', {
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ environmentId: 'env-a', name: 'Quarterly survey' }),
    res: { data: { id: 'srvvictim0042' } },
  })
  const terminal = step(
    'org_b_owner',
    'POST',
    '/environments/env-b/surveys/srvvictim0042/summary',
    {
      headers: { 'next-action': ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' },
      body: JSON.stringify([{ surveyId: 'srvvictim0042' }]),
      res: { success: true },
    },
  )
  assert.equal(terminal.tpl.decoded.transport, 'next-action')
  const readback = selectWitnessReadback({
    steps: [setup, terminal],
    terminal,
    setup: [setup],
    victimPersona: 'org_a_owner',
    sameTenantAsTerminal: false,
    seedValues: [],
    boundValues: [],
    sharedParentIds: [],
    loggedAll: () => [],
  })
  assert.ok(readback, 'a readback frame is synthesized without any recorded page GET')
  assert.ok(isSynthesizedRscReadback(readback))
  assert.equal(readback.persona, 'org_a_owner')
  assert.equal(readback.tpl.tree.method, 'GET')
  assert.equal(readback.fact.pathAndQuery, '/environments/env-a/surveys/srvvictim0042/summary')
  assert.ok(!Object.keys(readback.tpl.tree.headers).some(k => k.toLowerCase() === 'next-action'))
  const plan = { secondaryFk: null, readback, terminal } as unknown as TracePlan
  assert.equal(
    needsRscReadbackUpgrade(plan),
    true,
    'the synthesized frame must be re-read as RSC: 1',
  )
  const mode = resolveWitnessReplayMode(
    { mode: 'write', secondaryFk: null, witnessMode: 'tenancy_canary' } as unknown as TracePlan,
    terminal,
    { oracle: 'tenancy_canary' },
  )
  assert.equal(
    mode,
    'delete',
    'an id-only Server Action write resolves to delete before readback selection',
  )
})

/** Recorded delete transcript: victim create, RSC page read, anon control, attacker action, victim RSC re-read. */
function deleteScenario(twin: 'vulnerable' | 'clean') {
  const seed = mintHostTenancyCanary('org_a_owner', 'victim_seed')
  const recorded: RecordedRequestExchange[] = []
  const send = (
    persona: PersonaKey | null,
    method: string,
    pathAndQuery: string,
    status: number,
    res: { headers: Record<string, string>; body: string },
    req?: { headers: Record<string, string>; body: string },
  ): string => {
    const exchangeId = `ex_${recorded.length + 1}`
    recorded.push({
      exchangeId,
      origin: ORIGIN,
      method,
      pathAndQuery,
      ...(persona ? { persona } : {}),
      requestHeaders: req?.headers ?? { accept: 'text/x-component', rsc: '1' },
      ...(req ? { requestBody: req.body } : {}),
      status,
      responseHeaders: res.headers,
      responseBody: res.body,
      timestampMs: recorded.length * 10,
    } as RecordedRequestExchange)
    return exchangeId
  }
  const json = (v: unknown) => ({
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(v),
  })
  const page = (title: string | null) => ({
    headers: FLIGHT,
    body: `0:${JSON.stringify(['$', 'main', null, { recordId: RECORD_ID, title: title ?? 'empty' }])}\n`,
  })
  const createBody = {
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ title: seed }),
  }
  const setup = send(
    'org_a_owner',
    'POST',
    '/api/records',
    201,
    json({ id: RECORD_ID, title: seed }),
    createBody,
  )
  const pagePath = '/workspace/org-a/records'
  const before = send('org_a_owner', 'GET', pagePath, 200, page(seed))
  const action = {
    headers: { 'next-action': ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' },
    body: JSON.stringify([{ recordId: RECORD_ID }]),
  }
  const flightOk = { headers: FLIGHT, body: '0:{"a":"$@1"}\n1:{"success":true}\n' }
  // Delete mode binds only a denied same-object control sent BEFORE the probe.
  const control = send(
    null,
    'POST',
    '/workspace/org-b/records',
    401,
    json({ error: 'unauth' }),
    action,
  )
  const probe =
    twin === 'vulnerable'
      ? send('org_b_owner', 'POST', '/workspace/org-b/records', 200, flightOk, action)
      : send(
          'org_b_owner',
          'POST',
          '/workspace/org-b/records',
          403,
          json({ error: 'forbidden' }),
          action,
        )
  const after = send('org_a_owner', 'GET', pagePath, 200, page(twin === 'vulnerable' ? null : seed))
  const ledger: HostCanaryMintRecord[] = [
    {
      canary: seed,
      ownerPersona: 'org_a_owner',
      ownerTenant: 'org-a',
      purpose: 'victim_seed',
      mintedInExchangeId: setup,
    },
  ]
  return { seed, recorded, ledger, setup, before, probe, control, after }
}

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: PersonaKey): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `owner (${TENANT[handle]})`,
    tenantRef: TENANT[handle],
    privilege: 'owner',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}`,
    canaryMarkers: [],
  })
  return new Map([
    ['org_a_owner', mk('org_a_owner')],
    ['org_b_owner', mk('org_b_owner')],
  ])
}

test('(c) delete pair is decoupled from a POST create owner anchor', () => {
  const s = deleteScenario('vulnerable')
  const ex: TenancyCanaryExchange[] = s.recorded.map((r, i) => ({
    exchangeId: r.exchangeId,
    seq: i + 1,
    origin: r.origin,
    method: r.method,
    path: r.pathAndQuery,
    ...(r.requestHeaders ? { requestHeaders: r.requestHeaders } : {}),
    ...(r.requestBody !== undefined ? { requestBody: r.requestBody } : {}),
    status: r.status,
    responseHeaders: r.responseHeaders ?? {},
    responseBody: r.responseBody as string,
    actorPersona: r.persona ?? null,
    actorTenant: r.persona ? TENANT[r.persona as PersonaKey] : null,
    actorRole: null,
  }))
  const byId = (id: string) => ex.find(e => e.exchangeId === id)!
  const decode = (e: TenancyCanaryExchange) =>
    decodeProtocolRequest({
      origin: e.origin,
      method: e.method,
      path: e.path,
      ...(e.requestHeaders ? { headers: e.requestHeaders } : {}),
      ...(e.requestBody !== undefined ? { body: e.requestBody } : {}),
    })
  const pair = pickTenancyReadbackPair({
    mode: 'delete',
    allExchanges: ex,
    probe: byId(s.probe),
    anchor: byId(s.setup),
    secFk: null,
    canary: s.seed,
    isRead: e => decode(e).isReadOperation,
    echoes: (e, c) => (e.responseBody ?? '').includes(c),
    requestHas: (e, c) => String(e.requestBody ?? '').includes(c),
    metaOf: e => ({ transport: decode(e).transport, operationKey: decode(e).operationKey }),
    probeOpKey: decode(byId(s.probe)).operationKey,
    mintedInExchangeId: s.setup,
  })
  assert.equal(
    pair.beforeRead?.exchangeId,
    s.before,
    'readback_before is the GET read, never the POST create',
  )
  assert.equal(
    pair.afterRead?.exchangeId,
    s.after,
    'readback_after pairs on the same GET read operation',
  )
})

test('(c) delete owner arm prefers a canary-bearing readback_before, else victim_setup', () => {
  const canary = mintHostTenancyCanary('org_a_owner')
  const facts = new Map<string, Partial<HostExchangeFact>>([
    ['rb', { responseHeaders: FLIGHT, rawResponseBody: deepPage(3, 2, canary) }],
    ['rb_empty', { responseHeaders: FLIGHT, rawResponseBody: deepPage(3, 2, 'no-canary-here') }],
  ])
  const factLog = { getExchange: (id: string) => facts.get(id) } as never
  const replay = { mode: 'delete', witnessMode: 'tenancy_canary' } as const
  const round = (before: string) => ({
    arms: { victim_setup: 'setup', readback_before: before },
    factLog,
    victimCanary: canary,
  })
  assert.equal(ownerArmOf(replay as never, round('rb') as never), 'rb')
  assert.equal(ownerArmOf(replay as never, round('rb_empty') as never), 'setup')
  assert.equal(
    ownerArmOf({ mode: 'read', witnessMode: 'tenancy_canary' } as never, round('rb') as never),
    'setup',
  )
})

for (const twin of ['vulnerable', 'clean'] as const) {
  test(`(d) kernel settles the decoupled delete pair (${twin} twin)`, () => {
    const s = deleteScenario(twin)
    const out = evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      mode: 'delete',
      recordedExchanges: s.recorded,
      personas: personas(),
      terminalExchangeId: s.probe,
      controlExchangeId: s.control,
      ownerExchangeId: s.setup,
      hostMintLedger: s.ledger,
    })
    assert.notEqual(
      out.rejectedBy,
      'missing_or_invalid_after_readback',
      `${out.rejectedBy}: ${out.reason}`,
    )
    if (twin === 'clean')
      assert.equal(out.confirmed, false, 'denied 403 action never confirms (0 FP)')
    else assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  })
}
