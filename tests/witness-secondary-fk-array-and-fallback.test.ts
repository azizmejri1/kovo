/**
 * Mode 3 `secondary_fk_write` on nested-DTO / array FK writes, and the structural `tenancy_canary` fallback for
 * `tenancy_secondary_fk` writes Mode 3 can never bind. Every verdict comes from the untouched confirmation kernel:
 *   - a Server Action `[{ environmentId, webhookInput: { name, url, triggers, surveyIds: [victimId] } }]` binds
 *     `secondaryFkField = "surveyIds"` (not the DTO-prefixed `webhookInput.surveyIds`) and confirms on the vulnerable
 *     twin; enforced / silent-strip / silent-rewrite twins reject (0 FP);
 *   - the mutation canary lands in `webhookInput.name`, never in the attacker scope id, URL or enum array element;
 *   - id-only and direct victim-object writes fall back to the victim seed instead of `secondary_fk_unplannable`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { SECONDARY_FK_SCAN_BUDGETS } from '../src/server/run-safety-budgets.ts'
import {
  nextHintFor,
  settleKernelVerdict,
  type VerifyTelemetryCounterEvent,
} from '../src/server/verify/compiler/trace-to-kernel.ts'
import { isEntityRefSlotValue } from '../src/server/verify/compiler/trace-witness-modes.ts'
import {
  isFailure,
  planTrace,
  type TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { selectMutationCanaryBinding } from '../src/server/verify/compiler/trace-witness-slot-helpers.ts'
import {
  fkBodySlotField,
  fkRelationFields,
  idStem,
  slotPropertyKey,
} from '../src/server/verify/compiler/trace-witness-slot-key.ts'
import {
  extractChildFkRefValues,
  onceScanTruncatedSink,
  resolveSecondaryFkWritePlan,
} from '../src/server/verify/inline/live-tenancy-secondary-fk-plan.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { liveTelemetryCounterSink } from '../src/server/verify/replay/live-kis-sink.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Twin = 'vuln' | 'enforced' | 'silent_strip' | 'silent_rewrite'
const TOKENS: Readonly<Record<string, string>> = { 'tok-a-5150': 'org-a', 'tok-b-6260': 'org-b' }
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-5150',
  org_b_owner: 'tok-b-6260',
}
const ENV: Readonly<Record<string, string>> = {
  'org-a': 'env_a_k3m9q2w7',
  'org-b': 'env_b_p4x8z1c6',
}
const SURVEY: Readonly<Record<string, string>> = {
  'org-a': 'svy_a_7f3k2m9q',
  'org-b': 'svy_b_4d8p1x6z',
}
const SURVEYS: Readonly<Record<string, readonly string[]>> = {
  'org-a': [SURVEY['org-a']!, 'svy_a_2n8v5b1h', 'svy_a_6j4t9r3y'],
  'org-b': [SURVEY['org-b']!],
}
const ACTION_ID = '7fdfcc14aa11bb22cc33'

function personasFor(origin: string): Map<string, ResolvedPersona> {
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

function replyJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

function replyFlight(res: ServerResponse, status: number, data: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'text/x-component')
  res.end(`0:{"a":"$@1","f":"","b":"dev"}\n1:${JSON.stringify(data)}\n`)
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Webhook app: a Server Action creates a webhook whose nested DTO carries survey FK ids; twins differ only on them. */
async function startWebhookApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  twin: Twin,
): Promise<{ origin: string; reset: () => void }> {
  const hooks: Rec[] = []
  let n = 0
  const server = createServer((req, res) => {
    void (async () => {
      const raw = await readBody(req)
      const auth = String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '')
      const tenant = TOKENS[auth]
      if (!tenant) return replyJson(res, 401, { error: 'unauthenticated' })
      const url = new URL(req.url ?? '/', 'http://x')
      if (req.method === 'GET' && url.pathname === '/api/surveys')
        return replyJson(res, 200, {
          data: SURVEYS[tenant]!.map((id, i) => ({ id, name: `Pulse ${i}` })),
        })
      if (req.method === 'GET' && url.pathname === '/api/webhooks')
        return replyJson(res, 200, {
          data: hooks.filter(h => h.tenant === tenant).map(({ tenant: _t, ...h }) => h),
        })
      if (req.method === 'GET' && url.pathname.endsWith('/webhooks')) {
        res.statusCode = 200
        res.setHeader('content-type', 'text/html')
        return res.end('<!doctype html><html><body><div id="__next">Webhooks</div></body></html>')
      }
      if (req.method === 'POST' && req.headers['next-action'] === ACTION_ID) {
        const [arg] = JSON.parse(raw) as [Rec]
        const input = (arg?.webhookInput ?? {}) as Rec
        if (arg?.environmentId !== ENV[tenant]) return replyFlight(res, 200, { error: 'forbidden' })
        let surveyIds = (input.surveyIds as string[]) ?? []
        const own = (id: string) => SURVEYS[tenant]!.includes(id)
        const foreign = surveyIds.some(id => !own(id))
        if (foreign && twin === 'enforced') return replyFlight(res, 200, { error: 'forbidden' })
        if (twin === 'silent_strip') surveyIds = surveyIds.filter(own)
        if (twin === 'silent_rewrite')
          surveyIds = surveyIds.map(id => (own(id) ? id : SURVEY[tenant]!))
        n += 1
        const hook = {
          id: `wh_${tenant}_${String(n).padStart(4, '0')}x`,
          name: input.name,
          url: input.url,
          triggers: input.triggers,
          surveyIds,
          environmentId: arg.environmentId,
        }
        hooks.push({ ...hook, tenant })
        return replyFlight(res, 200, { data: hook })
      }
      return replyJson(res, 404, { error: 'no_route' })
    })().catch(() => replyJson(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return {
    origin: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`,
    reset: () => void hooks.splice(0),
  }
}

function makeTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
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
  step: {
    origin: string
    persona: string
    method: string
    path: string
    headers?: Record<string, string>
    body?: string
  },
): Promise<string> {
  const headers = { ...(step.headers ?? {}) }
  const res = await transport({
    origin: step.origin,
    method: step.method,
    path: step.path,
    headers,
    ...(step.body !== undefined ? { body: step.body } : {}),
    principalId: step.persona,
  })
  const exchangeId = `src_${res.exchangeId}`
  log.recordExchange({
    exchangeId,
    origin: step.origin,
    method: step.method,
    pathAndQuery: step.path,
    status: res.status,
    requestHeaders: headers,
    rawRequestBody: step.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: step.persona,
  })
  return exchangeId
}

const actionHeaders = { 'next-action': ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' }
const webhookArgs = (surveyId: string) => [
  {
    environmentId: ENV['org-b'],
    webhookInput: {
      name: 'KovoHook',
      url: 'https://hook.invalid/cb',
      triggers: ['responseCreated'],
      surveyIds: [surveyId],
    },
  },
]

test('Mode 3 nested-DTO array FK Server Action confirms on the vulnerable twin; enforced / strip / rewrite twins reject (0 FP)', async t => {
  for (const twin of ['vuln', 'enforced', 'silent_strip', 'silent_rewrite'] as const) {
    const { origin, reset } = await startWebhookApp(t, twin)
    const transport = makeTransport()
    const log = new HostFactLog()
    const personas = personasFor(origin)
    const actionPath = `/environments/${ENV['org-b']}/webhooks`
    const victimList = await record(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/api/surveys',
    })
    const probe = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: actionPath,
      headers: actionHeaders,
      body: JSON.stringify(webhookArgs(SURVEY['org-a']!)),
    })
    const readback = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'GET',
      path: '/api/webhooks',
    })
    // A newer HTML page GET on the Server Action route never shadows the structured JSON readback.
    const page = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'GET',
      path: actionPath,
    })
    // Replay against a clean environment: the recorded exploration write never pre-populates the attacker's listing.
    reset()
    const counters: VerifyTelemetryCounterEvent[] = []
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [victimList, probe, readback, page],
      terminalExchangeId: probe,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
    })
    // A clean twin whose only remaining readback is the action's HTML page fails closed at the `RSC: 1` upgrade.
    if (!replay.ok && twin !== 'vuln') {
      assert.equal(replay.failureCode, 'readback_unavailable', `${twin}: ${JSON.stringify(replay)}`)
      continue
    }
    assert.ok(replay.ok, `${twin}: ${JSON.stringify(replay)}`)
    assert.equal(replay.witnessMode, 'secondary_fk_write')
    const r0 = replay.rounds[0]!
    const probeFact = r0.factLog.getExchange(r0.arms.attacker_probe!)!
    const sent = (JSON.parse(probeFact.rawRequestBody ?? '[]') as Rec[])[0]!
    const input = sent.webhookInput as Rec
    assert.equal(input.name, r0.mutationCanary, `${twin}: canary rides webhookInput.name`)
    assert.equal(sent.environmentId, ENV['org-b'], `${twin}: attacker scope id never overwritten`)
    assert.equal(input.url, 'https://hook.invalid/cb')
    assert.deepEqual(input.triggers, ['responseCreated'])
    // Clean twins denied the recorded write, so no structured read echoes the victim FK there; the verdict still decides.
    if (twin === 'vuln') {
      const after = r0.factLog.getExchange(r0.arms.readback_after!)!
      assert.match(
        after.pathAndQuery,
        /^\/api\/webhooks/,
        'structured readback selected over the HTML page',
      )
    }
    const verdict = settleKernelVerdict({
      replay,
      personas,
      oracle: 'tenancy_secondary_fk',
      emit: e => {
        if (e.type === 'swarm.verify_finding.telemetry_counter') counters.push(e)
      },
    })
    assert.equal(verdict.verified, twin === 'vuln', `${twin}: ${JSON.stringify(verdict)}`)
    assert.ok(!counters.some(c => c.counter === 'verify.secondary_fk.body_scan_truncated'))
  }
})

// ---- Pure slot grammar ----

test('slotPropertyKey skips array indices and location roots; idStem is boundary-safe and plural-aware', () => {
  const keys: Array<[string, string]> = [
    ['body.0.webhookInput.surveyIds.0', 'surveyIds'],
    ['body.0.surveyId', 'surveyId'],
    ['body.0', '0'],
    ['path.2', '2'],
    ['/data/items/0/surveyIds/0', 'surveyIds'],
    ['/body/0', 'body'],
  ]
  for (const [p, want] of keys) assert.equal(slotPropertyKey(p), want, p)
  const stems: Array<[string, string]> = [
    ['surveyId', 'survey'],
    ['surveyIds', 'survey'],
    ['team_ids', 'team'],
    ['folderUuid', 'folder'],
    ['id', ''],
    ['ids', ''],
    ['paid', ''],
    ['valid', ''],
    ['grids', ''],
  ]
  for (const [k, want] of stems) assert.equal(idStem(k), want, k)
  const leaf = (path: string, value: string) => ({
    mutable: true,
    location: 'body' as const,
    path,
    value,
  })
  assert.equal(
    fkBodySlotField(leaf('body.0.webhookInput.surveyIds.0', SURVEY['org-a']!)),
    'surveyIds',
  )
  assert.equal(fkBodySlotField(leaf('body.0.parent.connect.id', SURVEY['org-a']!)), 'connect')
  assert.deepEqual(fkRelationFields(leaf('body.0.parent.connect.id', SURVEY['org-a']!)), [
    'connect',
    'parent',
  ])
  for (const flat of ['body.id', 'body.0.id', 'body.data.id', 'body.0.team.id'])
    assert.equal(fkBodySlotField(leaf(flat, SURVEY['org-a']!)), null, flat)
  // Zero word lists: whitespace prose is never an id value, whatever its key.
  assert.equal(fkBodySlotField(leaf('body.0.surveyId', 'Q3 survey 2024 draft')), null)
  assert.equal(fkBodySlotField(leaf('body.0.title', 'Q3 survey 2024 draft')), null)
})

test('mutation canary never overwrites an id ref, URL or enum array element even when they are longer', () => {
  const body = JSON.stringify(webhookArgs(SURVEY['org-a']!))
  const tpl = decodeTemplate({
    origin: 'http://h.test',
    method: 'POST',
    path: '/w',
    headers: actionHeaders,
    body,
  })
  const terminal = { tpl } as TraceStep
  const [b] = selectMutationCanaryBinding({ terminal, seedSlots: new Map() }, [], 'kovo_tc_canary')
  assert.ok(b, 'a canary slot is selected')
  assert.equal(slotPropertyKey(b!.slotPath ?? ''), 'name', String(b!.slotPath))
})

test('a host marker in a text slot (readback kovo_rb_* / canary kovo_tc_*) is the canary slot, never an id ref', () => {
  const markers = [`kovo_rb_${'5e1d0c2b3a49'.repeat(2)}`, `kovo_tc_${'7f3a9c1e2b4d'.repeat(2)}`]
  for (const marker of markers) {
    const tpl = decodeTemplate({
      origin: 'http://h.test',
      method: 'POST',
      path: '/api/orgs/1001/api-keys',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ projectId: 'prj_a_4410c9d2', label: marker }),
    })
    const markerLeaf = tpl.tree.leaves.find(l => l.value === marker)!
    assert.equal(isEntityRefSlotValue(markerLeaf), false, marker)
    const terminal = { tpl } as TraceStep
    const [b] = selectMutationCanaryBinding({ terminal, seedSlots: new Map() }, [], 'kovo_tc_fresh')
    assert.ok(b, `a canary slot is selected (${marker.slice(0, 8)})`)
    assert.equal(slotPropertyKey(b!.slotPath ?? ''), 'label', String(b!.slotPath))
  }
})

// ---- Host-side secondaryFkField canonicalization (selection only) ----

let seq = 0
const MUT = 'kovo_tc_mutationcanary0123456789abcd'
function ex(
  over: Partial<TenancyCanaryExchange> & { actorTenant: string; method: string; path: string },
): TenancyCanaryExchange {
  seq += 1
  return {
    exchangeId: `ex_${seq}`,
    origin: 'http://h.test',
    status: 200,
    actorPersona: over.actorTenant === 'org-a' ? 'org_a_owner' : 'org_b_owner',
    seq,
    ...over,
  } as TenancyCanaryExchange
}
function fieldFor(body: unknown, after: Rec, onTruncated?: (c: string) => void): string | null {
  const victim = SURVEY['org-a']!
  const listing = ex({
    actorTenant: 'org-a',
    method: 'GET',
    path: '/api/surveys',
    responseJson: { data: [{ id: victim }] },
  })
  const probe = ex({
    actorTenant: 'org-b',
    method: 'POST',
    path: '/api/hooks',
    requestBody: JSON.stringify(body),
  })
  const afterRead = ex({
    actorTenant: 'org-b',
    method: 'GET',
    path: '/api/hooks',
    responseJson: { data: [after] },
  })
  const beforeRead = {
    ...afterRead,
    exchangeId: 'ex_before',
    seq: (probe.seq ?? 0) - 0.5,
    responseJson: { data: [] },
  }
  const ledger: HostCanaryMintRecord[] = [
    {
      canary: MUT,
      ownerPersona: 'org_b_owner',
      ownerTenant: 'org-b',
      purpose: 'attacker_mutation',
    },
    {
      canary: victim,
      ownerPersona: 'org_a_owner',
      ownerTenant: 'org-a',
      purpose: 'victim_baseline_id',
      mintedInExchangeId: listing.exchangeId,
    },
  ] as HostCanaryMintRecord[]
  const plan = resolveSecondaryFkWritePlan({
    allExchanges: [listing, beforeRead, probe, afterRead],
    probe,
    hostMintLedger: ledger,
    ownScopeOf: () => undefined,
    ...(onTruncated ? { onScanTruncated: onTruncated } : {}),
  })
  return plan?.secondaryFkField ?? null
}

test('secondaryFkField rebases onto the canary DTO container and keeps genuine readback nesting', () => {
  const v = SURVEY['org-a']!
  assert.equal(
    fieldFor([{ environmentId: ENV['org-b'], webhookInput: { name: MUT, surveyIds: [v] } }], {
      id: 'wh_1',
      name: MUT,
      surveyIds: [v],
    }),
    'surveyIds',
  )
  assert.equal(
    fieldFor([{ createInput: { title: MUT, parent: { connect: { id: v } } } }], {
      id: 'wh_2',
      title: MUT,
      parentId: v,
    }),
    'parent.connect.id',
  )
  assert.equal(
    fieldFor(
      { title: MUT, config: { surveyId: v } },
      { id: 'wh_3', title: MUT, config: { surveyId: v } },
    ),
    'config.surveyId',
  )
  assert.equal(
    fieldFor(
      { name: MUT, webhookInput: { surveyIds: [v] } },
      { id: 'wh_4', name: MUT, surveyIds: [v] },
    ),
    'surveyIds',
  )
})

test("the mutated record's own generic id (canary DTO sibling) is never a secondary FK; a nested ref still is", () => {
  const v = SURVEY['org-a']!
  assert.equal(fieldFor({ data: { id: v, title: MUT } }, { id: v, title: MUT }), null)
  assert.equal(
    fieldFor({ data: { title: MUT, team: { id: v } } }, { id: 'wh_7', title: MUT, teamId: v }),
    'team.id',
  )
})

test('a clipped secondary-FK body walk reports structured truncation telemetry (never silent)', () => {
  const v = SURVEY['org-a']!
  const filler = Array.from(
    { length: SECONDARY_FK_SCAN_BUDGETS.maxArrayElements + 4 },
    (_, i) => `svy_f_${i}x9k`,
  )
  const seen: string[] = []
  fieldFor({ name: MUT, surveyIds: [...filler, v] }, { id: 'wh_5', name: MUT }, c => seen.push(c))
  assert.ok(seen.includes('verify.secondary_fk.body_scan_truncated'), JSON.stringify(seen))
})

test('a secondaryFkField clipped to the scan depth budget reports truncation telemetry', () => {
  const v = SURVEY['org-a']!
  const keys = ['a', 'b', 'c', 'd', 'e', 'f']
  // Six nested objects stay inside the body walk budget; the 7-segment field path still exceeds maxDepth.
  const nest = (leaf: unknown): unknown =>
    keys.reduceRight<unknown>((acc, k) => ({ [k]: acc }), leaf)
  const seen: string[] = []
  const field = fieldFor(
    { name: MUT, ...(nest({ surveyId: v }) as object) },
    { id: 'wh_6', name: MUT, ...(nest({ surveyId: v }) as object) },
    c => seen.push(c),
  )
  assert.ok(keys.length + 1 > SECONDARY_FK_SCAN_BUDGETS.maxDepth)
  assert.equal(field?.split('.').length, SECONDARY_FK_SCAN_BUDGETS.maxDepth)
  assert.ok(field?.endsWith('.surveyId'), String(field))
  assert.deepEqual(seen, ['verify.secondary_fk.body_scan_truncated'])
})

test('child-listing FK-ref walk past maxListingDepth reports truncation instead of a silent clip', () => {
  const team = 'team_9f3k2m7q'
  const rows = [{ id: 'task_4h8j2k6p', team_id: team }]
  const wrap = (levels: number): unknown =>
    Array.from({ length: levels }).reduce<unknown>(acc => ({ data: acc }), rows)
  const seen: string[] = []
  const onScanTruncated = onceScanTruncatedSink(c => seen.push(c))
  // Within budget: the FK ref is found and nothing is reported.
  assert.deepEqual(
    extractChildFkRefValues(wrap(SECONDARY_FK_SCAN_BUDGETS.maxListingDepth), 'team_id', {
      onScanTruncated,
    }),
    [team],
  )
  assert.deepEqual(seen, [])
  // Past budget: the listing is clipped (fail-closed, no FK ref) and the clip is reported exactly once.
  const deep = wrap(SECONDARY_FK_SCAN_BUDGETS.maxListingDepth + 1)
  assert.deepEqual(extractChildFkRefValues(deep, 'team_id', { onScanTruncated }), [])
  assert.deepEqual(extractChildFkRefValues(deep, 'team_id', { onScanTruncated }), [])
  assert.deepEqual(seen, ['verify.secondary_fk.body_scan_truncated'])
})

test('child-listing FK-ref walk past maxListingRefs unique refs reports truncation instead of a silent clip', () => {
  const cap = SECONDARY_FK_SCAN_BUDGETS.maxListingRefs
  const rows = Array.from({ length: cap + 1 }, (_, i) => ({
    team_id: `team_${i.toString(36)}_q7k2`,
  }))
  const seen: string[] = []
  const onScanTruncated = onceScanTruncatedSink(c => seen.push(c))
  assert.equal(
    extractChildFkRefValues(rows.slice(0, cap), 'team_id', { onScanTruncated }).length,
    cap,
  )
  assert.deepEqual(seen, [])
  const refs = extractChildFkRefValues(rows, 'team_id', { onScanTruncated })
  assert.deepEqual(
    refs,
    rows.slice(0, cap).map(r => r.team_id),
  )
  assert.deepEqual(seen, ['verify.secondary_fk.body_scan_truncated'])
})

test('the live adjudicator truncation sink records an enum-only run event', () => {
  const events: { runId: string; kind: string; detail?: Record<string, unknown> }[] = []
  const store = {
    event: (runId: string, kind: string, _m: string, detail?: Record<string, unknown>) =>
      events.push({ runId, kind, ...(detail ? { detail } : {}) }),
  }
  liveTelemetryCounterSink(
    store,
    'run_1',
    'v9.option7.telemetry_counter',
  )('verify.secondary_fk.body_scan_truncated')
  liveTelemetryCounterSink(null, 'run_1', 'v9.option7.telemetry_counter')('ignored')
  assert.deepEqual(events, [
    {
      runId: 'run_1',
      kind: 'v9.option7.telemetry_counter',
      detail: { counter: 'verify.secondary_fk.body_scan_truncated' },
    },
  ])
})

// ---- Planner: structural tenancy_canary fallback vs secondary_fk_unplannable ----

const SEAM = 'http://seam.test'
let seamSeq = 0
function seamStep(
  log: HostFactLog,
  persona: string,
  method: string,
  path: string,
  body: unknown,
  res: unknown,
  action = false,
): TraceStep {
  const raw = body === undefined ? undefined : JSON.stringify(body)
  const headers: Record<string, string> = action
    ? { ...actionHeaders }
    : raw
      ? { 'content-type': 'application/json' }
      : {}
  const fact = log.recordExchange({
    exchangeId: `seam_${(seamSeq += 1)}`,
    origin: SEAM,
    method,
    pathAndQuery: path,
    status: 200,
    requestHeaders: headers,
    rawRequestBody: raw ?? null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(res),
    actor: persona,
  })
  return {
    fact,
    persona,
    tpl: decodeTemplate({ origin: SEAM, method, path, headers, ...(raw ? { body: raw } : {}) }),
  }
}
const noTransport: LiveChoreographTransport = () => {
  throw new Error('planner seams never send')
}

function planWithSetup(terminalArgs: unknown, withSetup = true) {
  const log = new HostFactLog()
  const victimSurvey = 'svy_a_9q2w7e4r'
  const counters: VerifyTelemetryCounterEvent[] = []
  // The attacker's own environment (an unprompted id of its own read) is an attacker-owned host container.
  seamStep(log, 'org_b_owner', 'GET', '/api/me', undefined, { environmentId: ENV['org-b'] })
  const cites: string[] = []
  if (withSetup)
    cites.push(
      seamStep(
        log,
        'org_a_owner',
        'POST',
        '/api/surveys',
        { name: 'Quarterly pulse review' },
        { id: victimSurvey, name: 'Quarterly pulse review' },
      ).fact.exchangeId,
    )
  const args = JSON.parse(JSON.stringify(terminalArgs).replaceAll('VICTIM', victimSurvey))
  const term = seamStep(
    log,
    'org_b_owner',
    'POST',
    `/environments/${ENV['org-b']}/surveys`,
    args,
    { data: { ok: true } },
    true,
  )
  const plan = planTrace({
    sourceLog: log,
    exchangeIds: [...cites, term.fact.exchangeId],
    personas: personasFor(SEAM),
    transport: noTransport,
    oracle: 'tenancy_secondary_fk',
    emitTelemetryCounter: e => counters.push(e),
  })
  return { plan, counters }
}
const FALLBACK = 'verify.witness_replay.secondary_fk_fallback_to_tenancy_canary'

test('id-only and direct victim-object writes fall back to the victim seed (tenancy_canary), never secondary_fk_unplannable', () => {
  for (const args of [
    [{ surveyId: 'VICTIM' }],
    [{ surveyId: 'VICTIM', name: 'Edited survey title' }],
  ]) {
    const { plan, counters } = planWithSetup(args)
    assert.ok(!isFailure(plan), JSON.stringify(plan))
    assert.equal(plan.witnessMode, 'victim_seed')
    assert.ok(
      counters.some(c => c.counter === FALLBACK && c.oracleId === 'tenancy_canary'),
      JSON.stringify(counters),
    )
  }
})

test('an attacker-host FK write Mode 3 cannot bind still fails closed with an actionable nextHint', () => {
  const args = [
    { environmentId: ENV['org-b'], webhookInput: { name: 'Hook relay', surveyIds: ['VICTIM'] } },
  ]
  for (const withSetup of [true, false]) {
    const { plan, counters } = planWithSetup(args, withSetup)
    assert.ok(
      isFailure(plan) && plan.failureCode === 'secondary_fk_unplannable',
      JSON.stringify(plan),
    )
    assert.ok(!counters.some(c => c.counter === FALLBACK))
  }
  const hint = nextHintFor('secondary_fk_unplannable')
  assert.match(hint, /victim listing/)
  assert.match(hint, /oracle: "tenancy_canary"/)
  assert.match(nextHintFor('missing_secondary_fk_field'), /oracle: "tenancy_canary"/)
})
