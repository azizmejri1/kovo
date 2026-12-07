/**
 * Live entity-factory recipe bus + polyglot witness baseline pool, on synthetic wire fixtures:
 *   1. the live factory port learns create recipes from host-recorded facts (`learnFromExchanges`), Server Action
 *      recipes take their entity kind from the static export (`actionExports`), and the witness factory seed learns live
 *      recipes on a recipe miss (`verify.entity_factory.learned_live_recipes`);
 *   2. the sandbox REPL pool is sized to the resolved asset pool width (operator env pin still wins);
 *   3. tRPC / GraphQL / paginated REST / RSC Flight collection reads are Mode 2 / Mode 3 baseline anchors exactly when
 *      the verifier's clean-read harvest admits them (id-scoped reads and RSC detail routes never are: 0 FP);
 *   4. Mode 3 plans an FK passed as a Next.js Server Action positional argument;
 *   5. an opaque-action victim write binds across pages only by a minted id or a page-named slot stem;
 *   6. `tenancy_secondary_fk` on a direct victim-entity mutation falls back to the factory-seeded Mode 1 victim, while
 *      cross-bound FK writes and attacker-host writes still fail closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  createLiveEntityFactory,
  liveActionExportNames,
  resolveLiveSandboxReplCapacity,
} from '../src/server/engine/live-adapters.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import type { VerifyTelemetryCounterEvent } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { opaqueActionVictimWrite } from '../src/server/verify/compiler/trace-witness-action-backsetup.ts'
import {
  flightPositionalFkField,
  isPolyglotBaselineAnchor,
  isReplayableCollectionOrScopedRead,
} from '../src/server/verify/compiler/trace-witness-baseline-pool.ts'
import {
  resolveFactorySeed,
  seedVictimViaFactory,
} from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import {
  planBaselineReadArms,
  planSecondaryFkWriteArms,
  secondaryFkWriteSlots,
  type ModePlanContext,
} from '../src/server/verify/compiler/trace-witness-modes.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  operationEntityTails,
  rankFactoryKindHints,
  shouldInvokeFactorySeedFallback,
} from '../src/server/verify/compiler/trace-witness-seed-fallback.ts'
import { failsUnplannedSecondaryFk } from '../src/server/verify/compiler/trace-witness-slot-helpers.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import {
  findAttackerBaselineExchange,
  isCleanEmptyQueryGet,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const ORIGIN = 'http://polyglot.fixture.test'
const ACTION = 'ab'.repeat(20)
const VIC_WIDGET = 'wdg_a_7f3a9c21b4'
const ATT_WIDGET = 'wdg_b_2c8e6d0f13'
const VIC_ENV = 'env_a_5k2m9q7x1z'
const VIC_TEAM = 'team_a_9q2w7e4r6t'
const ATT_TEAM = 'team_b_3v6n1m8k2j'
type Rec = Record<string, unknown>

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} owner)`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: `tok-${handle}`,
      canaryMarkers: [],
    }) as unknown as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', VIC_TEAM)],
    ['org_b_owner', mk('org_b_owner', ATT_TEAM)],
  ])
}

let seq = 0
interface StepOpts {
  readonly body?: unknown
  readonly res?: unknown
  readonly status?: number
  readonly headers?: Readonly<Record<string, string>>
  readonly action?: boolean
}
function step(
  log: HostFactLog,
  persona: string,
  method: string,
  path: string,
  o: StepOpts = {},
): TraceStep {
  const raw = o.body === undefined ? undefined : JSON.stringify(o.body)
  const headers: Record<string, string> = o.action
    ? {
        accept: 'text/x-component',
        'content-type': 'text/plain;charset=UTF-8',
        'next-action': ACTION,
      }
    : raw
      ? { 'content-type': 'application/json' }
      : {}
  Object.assign(headers, o.headers ?? {})
  const resRaw = typeof o.res === 'string' ? o.res : JSON.stringify(o.res ?? {})
  const resCt = typeof o.res === 'string' ? 'text/x-component' : 'application/json'
  const fact = log.recordExchange({
    exchangeId: `pg_${(seq += 1)}`,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status: o.status ?? 200,
    requestHeaders: headers,
    rawRequestBody: raw ?? null,
    responseHeaders: { 'content-type': resCt },
    rawResponseBody: resRaw,
    actor: persona,
  })
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method,
    path,
    headers,
    ...(raw ? { body: raw } : {}),
  })
  return { fact, persona, tpl }
}

function ctxFor(log: HostFactLog, terminal: TraceStep, steps: TraceStep[]): ModePlanContext {
  return {
    sourceLog: log,
    personas: personas(),
    steps,
    terminal,
    hops: [],
    hasVictimSeedSetup: false,
    hasSetupFreeRbac: false,
    allowedTenantHeaders: new Set(),
    tenantHeadersByTenant: new Map(),
    templateOf: (f: Readonly<HostExchangeFact>) =>
      decodeTemplate({
        origin: f.origin,
        method: f.method,
        path: f.pathAndQuery,
        headers: f.requestHeaders,
        ...(f.rawRequestBody ? { body: f.rawRequestBody } : {}),
      }),
  }
}

const trpcGet = (proc: string, input: Rec) =>
  `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify({ json: input }))}`
/** Verifier-side harvest predicate over a recorded step (parity check), under an attested own scope. */
const verifierHarvests = (s: TraceStep, ownScope?: ReadonlySet<string>) =>
  isCleanEmptyQueryGet(
    {
      method: s.fact.method,
      path: s.fact.pathAndQuery,
      requestHeaders: s.fact.requestHeaders,
      ...(s.fact.rawRequestBody !== null ? { requestBody: s.fact.rawRequestBody } : {}),
    },
    ownScope,
  )

/** Echoing create endpoint stand-in: 201 with the sent body plus a fresh opaque id. */
function echoTransport() {
  const sent: { path: string; principalId?: string }[] = []
  let n = 0
  const transport = async (req: { path: string; body?: string; principalId?: string }) => {
    sent.push({ path: req.path, ...(req.principalId ? { principalId: req.principalId } : {}) })
    const body = req.body ? (JSON.parse(req.body) as Rec) : {}
    return {
      status: 201,
      exchangeId: `hx_${(n += 1)}`,
      headers: { 'content-type': 'application/json' },
      bodyText: JSON.stringify({ ...body, id: `wdg_m_${String(n).padStart(10, '0')}` }),
    }
  }
  return { sent, transport }
}
let runSeq = 0
const liveFactory = (actionExports?: ReadonlyMap<string, string>) => {
  const { sent, transport } = echoTransport()
  const live = createLiveEntityFactory({
    runId: `polyglot-live-${(runSeq += 1)}`,
    personaLedger: new PersonaObjectLedger(),
    wireCatalog: null,
    vault: null,
    allowedOrigins: [ORIGIN],
    transport,
    mintCanary: () => `kovo_tc_${String((runSeq += 1)).padStart(32, '0')}`,
    ...(actionExports ? { actionExports } : {}),
  })
  return { live, sent }
}

// ---- 1. Live recipe bus ----

test('live port learns Server Action create recipes from facts; actionExports binds the export entity kind', () => {
  const fact = {
    exchangeId: 'f_action_create',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/dashboard',
    status: 200,
    requestHeaders: { 'next-action': ACTION, 'content-type': 'text/plain;charset=UTF-8' },
    rawRequestBody: JSON.stringify([{ title: 'Quarterly planning notes' }]),
    responseHeaders: { 'content-type': 'text/x-component' },
    rawResponseBody: `0:{"a":"$@1","f":"","b":"b1"}\n1:{"id":"${VIC_WIDGET}","title":"Quarterly planning notes"}\n`,
    actor: 'org_a_owner',
  }
  const exports = liveActionExportNames([
    { actionId: ACTION.toUpperCase(), exportName: 'createWidgetAction' },
    { actionId: ACTION, exportName: 'shadowedAction' },
    { actionId: 'cd'.repeat(20) },
  ])
  assert.deepEqual(
    [...exports],
    [[ACTION, 'createWidgetAction']],
    'lower-case ids, first export wins',
  )
  const bound = liveFactory(exports)
  assert.equal(bound.live.port.learnFromExchanges([fact]), 1)
  assert.equal(bound.live.factory.recipeFor('widget')?.entityKind, 'widget')
  const unbound = liveFactory()
  assert.equal(unbound.live.port.learnFromExchanges([fact]), 1)
  assert.equal(
    unbound.live.factory.recipeFor('widget'),
    undefined,
    'no export: the page name is the only kind',
  )
  // Out-of-scope facts never teach the factory.
  assert.equal(
    liveFactory(exports).live.port.learnFromExchanges([
      { ...fact, origin: 'http://elsewhere.test' },
    ]),
    0,
  )
})

function factorySeedRound(
  port: Parameters<typeof seedVictimViaFactory>[0]['input']['entityFactory'],
) {
  const log = new HostFactLog()
  step(log, 'org_a_owner', 'POST', '/api/widgets', {
    body: { title: 'Victim widget prose' },
    res: { id: VIC_WIDGET, title: 'Victim widget prose' },
    status: 201,
  })
  const terminal = step(log, 'org_b_owner', 'PATCH', `/api/widgets/${VIC_WIDGET}`, {
    body: { title: 'Attacker edit prose' },
    res: { id: VIC_WIDGET, title: 'Attacker edit prose' },
  })
  const factorySeed = resolveFactorySeed(personas(), terminal, [])
  assert.ok(factorySeed, 'factory seed resolves a victim persona + target slot')
  assert.ok(factorySeed.kindHints.includes('widget'), JSON.stringify(factorySeed.kindHints))
  const counters: VerifyTelemetryCounterEvent[] = []
  const { transport, sent } = echoTransport()
  const args = {
    input: {
      entityFactory: port ?? null,
      personas: personas(),
      transport,
      sourceLog: log,
      oracle: 'tenancy_canary',
      emitTelemetryCounter: (e: VerifyTelemetryCounterEvent) => counters.push(e),
    },
    log: new HostFactLog(),
    idMap: new Map<string, string>(),
    pinned: new Set<string>(),
  }
  const ledger: HostCanaryMintRecord[] = []
  return { args, ledger, counters, sent, plan: { factorySeed, terminal } }
}

test('witness factory seed learns live recipes on a recipe miss, then mints the victim (counter emitted)', async () => {
  const { live } = liveFactory()
  const r = factorySeedRound(live.port)
  const out = await seedVictimViaFactory(r.args, r.plan, r.ledger, 0)
  assert.ok(out && !('ok' in out), JSON.stringify(out))
  assert.ok(
    r.args.idMap.get(VIC_WIDGET)?.startsWith('wdg_m_'),
    'target id rebound to the minted entity',
  )
  assert.ok(r.counters.some(c => c.counter === 'verify.entity_factory.learned_live_recipes'))
  // A port without live learning fails closed with an actionable `no_victim_setup`.
  const { live: other } = liveFactory()
  const noLearn = factorySeedRound({ mintAndBind: other.port.mintAndBind })
  const miss = await seedVictimViaFactory(noLearn.args, noLearn.plan, noLearn.ledger, 0)
  assert.ok(miss && 'ok' in miss && miss.failureCode === 'no_victim_setup', JSON.stringify(miss))
  assert.equal(noLearn.counters.length, 0)
})

test('factory seed fallback policy + polyglot kind hint ranking', () => {
  const s = { lastReason: 'no_recipe', canLearnLive: true, learnedLive: false }
  assert.equal(shouldInvokeFactorySeedFallback(s), true)
  assert.equal(shouldInvokeFactorySeedFallback({ ...s, lastReason: 'create_failed' }), false)
  assert.equal(shouldInvokeFactorySeedFallback({ ...s, canLearnLive: false }), false)
  assert.equal(shouldInvokeFactorySeedFallback({ ...s, learnedLive: true }), false)
  assert.deepEqual(operationEntityTails('updateWidgetComment'), ['widgetComment', 'comment'])
  assert.deepEqual(operationEntityTails('create_widget'), ['widget'])
  const hints = rankFactoryKindHints({
    stem: '',
    opName: 'updateWidget',
    pathSegments: [],
    targetValue: VIC_WIDGET,
    transport: 'graphql',
  })
  assert.deepEqual(hints, ['updateWidget', 'widget'], 'GraphQL op name contributes its entity tail')
  const rest = rankFactoryKindHints({
    stem: 'widget',
    opName: 'PATCH /api/widgets/:id',
    pathSegments: ['api', 'widgets', VIC_WIDGET, '0123456789abcdef0123'],
    targetValue: VIC_WIDGET,
    transport: 'rest',
  })
  assert.equal(rest[0], 'widget')
  assert.ok(!rest.includes(VIC_WIDGET) && !rest.includes('0123456789abcdef0123'))
})

// ---- 2. Sandbox REPL pool sizing ----

test('sandbox REPL pool follows the asset pool width, capped at the single-origin swarm ceiling', () => {
  assert.equal(resolveLiveSandboxReplCapacity(6, 20, {}), 20)
  assert.equal(resolveLiveSandboxReplCapacity(6, 40, {}), 24)
  assert.equal(resolveLiveSandboxReplCapacity(6, 2, {}), 6)
  assert.equal(resolveLiveSandboxReplCapacity(6, Number.NaN, {}), 6)
  assert.equal(
    resolveLiveSandboxReplCapacity(6, 20, { KOVO_SANDBOX_REPL_CONCURRENCY: '4' }),
    4,
    'env pin wins',
  )
})

// ---- 3. Polyglot baseline pool ----

test('tRPC / GraphQL / paginated REST / RSC collection reads are anchors exactly when the verifier harvests them', () => {
  const log = new HostFactLog()
  const carried = new Set([VIC_WIDGET, ATT_TEAM])
  const vicScope: ReadonlySet<string> = new Set([VIC_TEAM])
  const admitted = [
    // Structural numeric paging scalars + a scope value equal to the caller's attested own tenant.
    step(
      log,
      'org_a_owner',
      'GET',
      trpcGet('widget.list', { page: 1, limit: 20, teamId: VIC_TEAM }),
    ),
    step(log, 'org_a_owner', 'POST', '/graphql', {
      body: {
        query:
          'query W($first: Int, $after: String) { widgets(first: $first, after: $after) { id } }',
        variables: { first: 5, after: null },
      },
    }),
    step(log, 'org_a_owner', 'POST', '/graphql', {
      body: {
        query: 'query W($first: Int) { widgets(first: $first) { id } }',
        variables: { first: 5 },
      },
    }),
  ]
  for (const s of admitted) {
    assert.equal(
      isReplayableCollectionOrScopedRead(s, carried, vicScope),
      true,
      s.fact.pathAndQuery,
    )
    assert.equal(verifierHarvests(s, vicScope), true, `verifier parity: ${s.fact.pathAndQuery}`)
    assert.equal(isPolyglotBaselineAnchor(s), true)
  }
  // The own-tenant scope arg is admitted ONLY by attested value equality, never by its argument name.
  const ownTeam = admitted[0]!
  assert.equal(
    isReplayableCollectionOrScopedRead(ownTeam, carried),
    false,
    'no attested scope: not admitted',
  )
  assert.equal(verifierHarvests(ownTeam), false, 'verifier parity without attested scope')
  const pagedRest = step(log, 'org_a_owner', 'GET', '/api/widgets?page=2&limit=20')
  const rscList = step(log, 'org_a_owner', 'GET', `/environments/${VIC_ENV}/widgets?_rsc=1x2ab`, {
    headers: { rsc: '1' },
  })
  assert.equal(isReplayableCollectionOrScopedRead(pagedRest, carried), true)
  assert.equal(isReplayableCollectionOrScopedRead(rscList, carried), true)
  assert.equal(isPolyglotBaselineAnchor(rscList), true)
  assert.equal(isPolyglotBaselineAnchor(pagedRest), false)
  const rejected = [
    step(
      log,
      'org_a_owner',
      'GET',
      trpcGet('widget.list', { page: 1, ownerRef: 'usr_a_55aa1234' }),
    ),
    // Unattested string args: an enum-looking filter object and a foreign team id are never admitted.
    step(log, 'org_a_owner', 'GET', trpcGet('widget.list', { filter: { status: 'open' } })),
    step(log, 'org_a_owner', 'GET', trpcGet('widget.list', { teamId: 'other-team-id' })),
    step(log, 'org_a_owner', 'POST', '/graphql', {
      body: { query: 'query { widgets(first: 5, filter: { status: "open" }) { id } }' },
    }),
    step(log, 'org_a_owner', 'POST', '/graphql', {
      body: {
        query: 'query W($teamId: ID) { widgets(teamId: $teamId) { id } }',
        variables: { teamId: ATT_TEAM },
      },
    }),
    step(log, 'org_a_owner', 'GET', '/api/widgets?page=2&limit=20&cursor=cur_8f7a6b5c4d'),
    step(log, 'org_a_owner', 'GET', '/api/widgets?ownerId=usr_a_55aa1234'),
    step(log, 'org_a_owner', 'GET', `/api/widgets?page=1&q=${VIC_WIDGET}`),
    step(log, 'org_a_owner', 'GET', '/widgets/42?_rsc=1x2ab', { headers: { rsc: '1' } }),
    step(log, 'org_a_owner', 'GET', '/api/widgets?page=1', { status: 403 }),
  ]
  for (const s of rejected) {
    assert.equal(
      isReplayableCollectionOrScopedRead(s, carried, vicScope),
      false,
      s.fact.pathAndQuery,
    )
    if (s.tpl.decoded.transport !== 'rest')
      assert.equal(verifierHarvests(s, vicScope), false, s.fact.pathAndQuery)
  }
})

test('Mode 2 plans a paginated tRPC victim listing as the baseline anchor', () => {
  const log = new HostFactLog()
  const listing = { result: { data: { json: [{ id: VIC_WIDGET, title: 'Roadmap' }] } } }
  const list = step(
    log,
    'org_a_owner',
    'GET',
    trpcGet('widget.list', { page: 1, perPage: 20, teamId: VIC_TEAM }),
    {
      res: listing,
    },
  )
  step(
    log,
    'org_b_owner',
    'GET',
    trpcGet('widget.list', { page: 1, perPage: 20, teamId: ATT_TEAM }),
    {
      res: { result: { data: { json: [{ id: ATT_WIDGET, title: 'Own' }] } } },
    },
  )
  const term = step(log, 'org_b_owner', 'GET', trpcGet('widget.byId', { id: VIC_WIDGET }), {
    res: { result: { data: { json: { id: VIC_WIDGET, title: 'Roadmap' } } } },
  })
  const plan = planBaselineReadArms(ctxFor(log, term, [list, term]))
  assert.ok(plan, 'paginated tRPC listing anchors Mode 2')
  assert.equal(plan.victimBaseline.fact.exchangeId, list.fact.exchangeId)
  assert.equal(plan.baselineId, VIC_WIDGET)
  assert.ok(
    plan.attackerBaseline,
    'attacker own-team listing of the same operation is the attacker baseline',
  )
  // Clean twin: an id-scoped victim listing is never an anchor (0 FP).
  const log2 = new HostFactLog()
  const scoped = step(
    log2,
    'org_a_owner',
    'GET',
    trpcGet('widget.list', { ownerRef: 'usr_a_55aa1234' }),
    {
      res: listing,
    },
  )
  const term2 = step(log2, 'org_b_owner', 'GET', trpcGet('widget.byId', { id: VIC_WIDGET }), {
    res: { result: { data: { json: { id: VIC_WIDGET } } } },
  })
  assert.equal(planBaselineReadArms(ctxFor(log2, term2, [scoped, term2])), null)
})

// ---- 4. Flight positional-argument FK ----

test('Mode 3 plans an FK passed as a Server Action positional argument echoed by the page route', () => {
  const log = new HostFactLog()
  const list = step(log, 'org_a_owner', 'GET', '/api/environments', {
    res: { results: [{ id: VIC_ENV, name: 'Production' }] },
  })
  const term = step(log, 'org_b_owner', 'POST', `/environments/${VIC_ENV}/widgets`, {
    body: [VIC_ENV, { name: 'Attacker widget prose' }],
    res: '0:{"a":"$@1","f":"","b":"b1"}\n1:{"ok":true}\n',
    action: true,
  })
  const leaf = term.tpl.tree.leaves.find(l => l.path === 'body.0')!
  assert.equal(flightPositionalFkField(leaf, term.tpl), 'environmentId')
  assert.ok(secondaryFkWriteSlots(term.tpl).fkLeaves.includes(leaf))
  const plan = planSecondaryFkWriteArms(ctxFor(log, term, [list, term]))
  assert.ok(plan, 'positional FK plans Mode 3')
  assert.equal(plan.fkField, 'environmentId')
  assert.equal(plan.ownFkSlotPath, 'body.0')
  assert.equal(plan.victimFkId, VIC_ENV)
  // A positional id the page route never carries has no relation field (fail closed).
  const loose = step(log, 'org_b_owner', 'POST', '/dashboard', {
    body: [VIC_ENV, { name: 'Attacker widget prose' }],
    action: true,
  })
  const looseLeaf = loose.tpl.tree.leaves.find(l => l.path === 'body.0')!
  assert.equal(flightPositionalFkField(looseLeaf, loose.tpl), null)
})

// ---- 5. Cross-page Next-Action back-setup ----

test('cross-page victim action write binds by minted id or page-named slot stem; never otherwise', () => {
  const log = new HostFactLog()
  const none = (): ReadonlySet<string> => new Set()
  const terminal = step(log, 'org_b_owner', 'POST', '/board/settings', {
    body: [{ widgetId: VIC_WIDGET, title: 'Attacker edit prose' }],
    action: true,
  })
  const created = step(log, 'org_a_owner', 'POST', '/widgets/new', {
    body: [{ title: 'Victim widget prose' }],
    res: `0:{"a":"$@1","f":"","b":"b1"}\n1:{"id":"${VIC_WIDGET}","title":"Victim widget prose"}\n`,
    action: true,
  })
  const base = { personas: personas(), terminal, attackerOwned: none }
  assert.equal(
    opaqueActionVictimWrite({ ...base, earlierLatestFirst: [created] })?.fact.exchangeId,
    created.fact.exchangeId,
  )
  const managed = step(log, 'org_a_owner', 'POST', '/widgets/manage', {
    body: [{ widgetId: VIC_WIDGET, title: 'Victim rename prose' }],
    action: true,
  })
  assert.equal(
    opaqueActionVictimWrite({ ...base, earlierLatestFirst: [managed] })?.fact.exchangeId,
    managed.fact.exchangeId,
  )
  // Clean twins: an unrelated page route, a same-tenant write, or an attacker-owned id never binds.
  const unrelated = step(log, 'org_a_owner', 'POST', '/settings/members/list', {
    body: [{ widgetId: VIC_WIDGET }],
    action: true,
  })
  assert.equal(opaqueActionVictimWrite({ ...base, earlierLatestFirst: [unrelated] }), null)
  const sameTenant = step(log, 'org_b_owner', 'POST', '/widgets/new', {
    body: [{ title: 'Own widget prose' }],
    res: `1:{"id":"${VIC_WIDGET}"}\n`,
    action: true,
  })
  assert.equal(opaqueActionVictimWrite({ ...base, earlierLatestFirst: [sameTenant] }), null)
  assert.equal(
    opaqueActionVictimWrite({
      ...base,
      earlierLatestFirst: [created],
      attackerOwned: () => new Set([VIC_WIDGET]),
    }),
    null,
  )
})

// ---- 6. tenancy_secondary_fk fallback to the factory-seeded victim ----

test('direct victim-entity mutation falls back to the factory seed; cross-bound / attacker-host FK writes fail closed', () => {
  const log = new HostFactLog()
  const project = 'prj_a_8x7c6v5b4n'
  const counters: VerifyTelemetryCounterEvent[] = []
  const input = {
    oracle: 'tenancy_secondary_fk',
    emitTelemetryCounter: (e: VerifyTelemetryCounterEvent) => counters.push(e),
  }
  const gate = (terminal: TraceStep, owned: readonly string[] = []) =>
    failsUnplannedSecondaryFk(input, {
      planned: null,
      terminal,
      hasVictimSeedSetup: false,
      attackerOwned: () => new Set(owned),
    })
  const direct = step(log, 'org_b_owner', 'PATCH', `/api/widgets/${VIC_WIDGET}`, {
    body: { projectId: project, note: 'Weekly sync notes' },
  })
  assert.equal(gate(direct), false, 'direct REST victim mutation -> factory-seeded Mode 1')
  assert.ok(
    counters.some(
      c => c.counter === 'verify.witness_replay.secondary_fk_fallback_to_tenancy_canary',
    ),
  )
  const selfId = step(log, 'org_b_owner', 'POST', '/api/trpc/widget.update', {
    body: { json: { id: VIC_WIDGET, projectId: project, note: 'Weekly sync notes' } },
  })
  assert.equal(gate(selfId), false, 'body self-id mutation -> factory-seeded Mode 1')
  const crossBound = step(log, 'org_b_owner', 'POST', '/api/tasks', {
    body: { projectId: project, note: 'Weekly sync notes' },
  })
  assert.equal(
    gate(crossBound),
    true,
    'a create referencing a victim FK stays secondary_fk_unplannable',
  )
  assert.equal(gate(direct, [project]), true, 'an attacker-owned host ref always fails closed')
  // Planned Mode 3 on a polyglot anchor emits the planned counter and never fails.
  const anchor = step(log, 'org_a_owner', 'GET', trpcGet('widget.list', { page: 1 }))
  const planned = failsUnplannedSecondaryFk(input, {
    planned: { victimBaseline: anchor },
    terminal: crossBound,
    hasVictimSeedSetup: false,
    attackerOwned: () => new Set(),
  })
  assert.equal(planned, false)
  assert.ok(counters.some(c => c.counter === 'verify.witness_replay.polyglot_baseline_planned'))
})

test('attacker-baseline lookup and the exchange-time harvest admit attested own-scope reads (verifier parity)', () => {
  const O = 'https://app.test'
  const ex = (
    id: string,
    seq: number,
    persona: string,
    tenant: string,
    path: string,
    json?: unknown,
  ) => ({
    exchangeId: id,
    seq,
    origin: O,
    method: 'GET',
    path,
    status: 200,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: persona,
    actorTenant: tenant,
  })
  const trpc = (proc: string, input: Record<string, string>) =>
    `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify(input))}`
  const anchor = ex('a', 1, 'victim', 'org-a', trpc('note.list', { teamId: 'team_org_a_17' }))
  const baseline = ex('b', 2, 'attacker', 'org-b', trpc('note.list', { teamId: 'team_org_b_91' }), {
    result: { data: [] },
  })
  const probe = ex('p', 3, 'attacker', 'org-b', trpc('note.byId', { id: 'note_victim_42' }))
  const scopes = new Map([['attacker', new Set(['team_org_b_91'])]])
  const ownScopeOf = (p: string | null | undefined) => scopes.get(p ?? '')
  const all = [anchor, baseline, probe]
  assert.equal(
    findAttackerBaselineExchange(all, anchor, probe, 'org-b', 'note_victim_42', ownScopeOf)
      ?.exchangeId,
    'b',
  )
  assert.equal(
    findAttackerBaselineExchange(all, anchor, probe, 'org-b', 'note_victim_42', () => undefined),
    undefined,
    'an unattested string argument never qualifies',
  )
  const harvest = (ownScope?: () => ReadonlySet<string> | undefined) => {
    const ledger: HostCanaryMintRecord[] = []
    registerBaselineIdsFromExchange(ledger, {
      exchangeId: 'v1',
      method: 'GET',
      status: 200,
      pathAndQuery: trpc('note.list', { teamId: 'team_org_a_17' }),
      responseJson: { result: { data: [{ id: 'note_victim_42' }] } },
      actorPersona: 'victim',
      actorTenant: 'org-a',
      ...(ownScope ? { ownScope } : {}),
    })
    return ledger.filter(m => m.purpose === 'victim_baseline_id').map(m => m.canary)
  }
  assert.deepEqual(
    harvest(() => new Set(['team_org_a_17'])),
    ['note_victim_42'],
  )
  assert.deepEqual(harvest(), [], 'without the attested scope the scoped read is not a baseline')
})
