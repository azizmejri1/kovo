/**
 * Universal `forkCapturedRequest` cutover across the prove / setup / swarm tools (hermetic, <5s).
 *
 * - ALL 10 `ctx.prove.*` methods settle `{ captureId }` arm specs through ONE `resolveProveArmRequest`
 *   (`prove-capture-fork.ts`: verbatim wire body, protocol / tenant headers kept, credential headers dropped, slot
 *   `patch` applied); unknown ids fail loudly.
 * - `ctx.setupVictim({ captureId })` forks the captured create under the victim persona into the run entity factory:
 *   canary in the top-ranked free-text leaf, minted id extracted and bound in the run `RunCanaryRegistry`.
 * - `http_send({ forkFrom })` / `verify_finding` Mode C reproducer `{ captureId }` steps resolve via the run vault, then
 *   the session fact log; typed errors on unknown handles / unbound swaps / incomplete literal steps.
 * - `inspect_exchange` spills to the durable run exchange record on a body-ring miss.
 * - D8: whole-token minted-id matching (`?batch=1` never matches PK `1`); free-text creates out-rank read-shaped Flight
 *   actions when back-resolving the victim setup.
 * - D9: read-shaped Next-Action captured frames are witness readbacks; bare `id` canonicalization on tRPC reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  resolveCapturedFork,
  resolveReproducerCaptureSteps,
  type CapturedForkSources,
} from '../src/server/engine/captured-fork-source.ts'
import { ArmedExchangeIndex } from '../src/server/engine/armed-exchange-index.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { createLiveEntityFactory } from '../src/server/engine/live-adapters.ts'
import { executeInspectExchange } from '../src/server/engine/option7-tool-executors.ts'
import { parseResponseJson } from '../src/server/engine/option7-tools.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { HTTP_SEND_TOOL } from '../src/server/engine/tools/registry.ts'
import { VERIFY_FINDING_PI_TOOL } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { pickCapturedReadback } from '../src/server/verify/compiler/trace-witness-readback-family.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { canonicalizeReadbackTemplate } from '../src/server/verify/compiler/trace-witness-target-alignment.ts'
import {
  requestCarriesId,
  resolveVictimBackSetup,
} from '../src/server/verify/compiler/trace-witness-victim-resolve.ts'
import { createCanaryVault } from '../src/server/verify/rpc/canary-vault.ts'
import type { ExploreCapturedFrame } from '../src/server/verify/rpc/explore-rpc-captured.ts'
import {
  setupVictimViaFactory,
  type ExploreSetupRequest,
  type ExploreSetupResponse,
} from '../src/server/verify/rpc/explore-rpc-setup-victim.ts'
import {
  handleUniversalProve,
  type UniversalProveHost,
} from '../src/server/verify/rpc/universal-prove-handlers.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const ORIGIN = 'http://wire.local'
const json = (v: unknown): string => JSON.stringify(v)

// ===== 1. all 10 ctx.prove.* settle { captureId } =====

const PROVE_FRAMES: Record<string, object> = {
  'cw-create': {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/notes?team=t1',
    headers: {
      'content-type': 'application/json',
      'x-team-id': 't1',
      cookie: 'sid=persona-session',
    },
    body: json({ title: 'hello world', noteId: 'n-7' }),
  },
  'cw-read': {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/notes/n-7',
    headers: { accept: 'application/json' },
  },
}

function proveHost() {
  const sent: Record<string, unknown>[] = []
  const counters: string[] = []
  const stop = (a: Record<string, unknown>): never => {
    sent.push(a)
    throw new Error('stop')
  }
  const legacyHost = {
    runId: 'r',
    transcript: new TranscriptStore(undefined, { runId: 'r' }),
    defaultOrigin: ORIGIN,
    runHttpExchange: async (a: Record<string, unknown>) => stop(a),
    runOob: async (a: Record<string, unknown>) => stop(a),
    runRace: async (a: Record<string, unknown>) => stop(a),
    scrubRecord: (v: unknown) => v,
  }
  const host = {
    canaryVault: createCanaryVault({ hmacKey: 'k'.repeat(32), freshStateId: 'fs' }),
    legacyHost,
    send: async (a: Record<string, unknown>) => stop(a),
    race: async (a: Record<string, unknown>) => stop(a),
    wire: () => undefined,
    wireRecords: () => [],
    response: () => ({ body: null, headers: null }),
    promotedArm: () => undefined,
    promote: () => {
      throw new Error('unexpected promote')
    },
    capturedTemplate: (id: string) => PROVE_FRAMES[id],
    bump: (c: string) => counters.push(c),
    scrubRecord: (v: unknown) => v,
  } as unknown as UniversalProveHost
  return { host, sent, counters }
}

const PROVE_CASES: Record<string, Record<string, unknown>> = {
  'prove.accessBoundary': { captureId: 'cw-read', probePersona: 'bob', controlPersona: 'alice' },
  'prove.persistedMutation': {
    readRoute: { captureId: 'cw-read' },
    mutation: { captureId: 'cw-create', patch: { title: 'edited' } },
    fieldPath: 'title',
    readPersona: 'alice',
    mutatePersona: 'bob',
  },
  'prove.headerContract': { mode: 'open_redirect', captureId: 'cw-read', persona: 'alice' },
  'prove.revocation': {
    read: { captureId: 'cw-read' },
    revocation: { captureId: 'cw-create' },
    persona: 'alice',
  },
  'prove.conservation': {
    read: { captureId: 'cw-read' },
    mutation: { captureId: 'cw-create' },
    persona: 'alice',
    leafPath: 'balance',
  },
  'prove.differential': {
    mode: 'boolean',
    persona: 'alice',
    booleanBase: 'base',
    control: { captureId: 'cw-create', patch: { title: '{{boolTrue}}' } },
    variant: { captureId: 'cw-create', patch: { title: '{{boolFalse}}' } },
  },
  'prove.oob': { inject: { target: { captureId: 'cw-create' }, persona: 'alice' } },
  'prove.race': {
    requests: [
      { captureId: 'cw-create', persona: 'alice' },
      { captureId: 'cw-create', persona: 'alice' },
    ],
  },
  'prove.injection': {
    persona: 'alice',
    control: { captureId: 'cw-create', patch: { title: 'plain' } },
    probe: { captureId: 'cw-create', patch: { title: 'variant' } },
  },
  'prove.signedUrlMint': {
    persona: 'alice',
    control: { captureId: 'cw-create' },
    probe: { captureId: 'cw-create', patch: { title: 'x' } },
  },
}

test('all 10 ctx.prove.* methods fork { captureId } arm specs through one resolver', async () => {
  assert.equal(Object.keys(PROVE_CASES).length, 10)
  for (const [op, args] of Object.entries(PROVE_CASES)) {
    const { host, sent, counters } = proveHost()
    const out = await handleUniversalProve(host, op, args, 'n').catch((e: Error) => e)
    assert.ok(
      counters.includes('rpc.universal_prove.capture_forked'),
      `${op}: capture fork counted`,
    )
    if (op === 'prove.oob') {
      // OOB mints its listener first; the forked inject target is asserted via the resolver below.
      assert.equal(sent[0]?.action, 'mint', op)
      continue
    }
    const first = sent[0]
    const req = (Array.isArray(first?.requests) ? first.requests[0] : first) as
      | Record<string, unknown>
      | undefined
    assert.ok(
      req,
      `${op}: an arm was sent (${out instanceof Error ? out.message : json(out).slice(0, 160)})`,
    )
    assert.equal(req.origin, ORIGIN, op)
    const headers = req.headers as Record<string, string>
    assert.equal(headers.cookie, undefined, `${op}: captured credentials never survive the fork`)
    if (String(req.path).startsWith('/api/notes?team=t1')) {
      assert.equal(req.method, 'POST', op)
      assert.equal(headers['x-team-id'], 't1', `${op}: tenant header replayed`)
      assert.equal(
        (JSON.parse(String(req.body)) as { noteId: string }).noteId,
        'n-7',
        `${op}: wire body kept`,
      )
    } else assert.match(String(req.path), /^\/api\/notes\/n-7/, op)
  }
  const { host } = proveHost()
  await assert.rejects(
    handleUniversalProve(host, 'prove.race', { requests: [{ captureId: 'cw-missing' }] }, 'n'),
    /Unknown captured template "cw-missing"/,
  )
})

// ===== 2. ctx.setupVictim({ captureId }) forks the captured create =====

test('ctx.setupVictim({ captureId }) forks the captured POST create, seeds a canary and binds the minted id', async () => {
  const runId = `fork-prove-cutover-${Date.now()}`
  const sends: ExploreSetupRequest[] = []
  const transport = async (req: ExploreSetupRequest): Promise<ExploreSetupResponse> => {
    sends.push(req)
    if (req.method === 'POST') {
      const body = JSON.parse(req.body ?? '{}') as Record<string, unknown>
      return {
        status: 201,
        exchangeId: `hx${sends.length}`,
        headers: { 'content-type': 'application/json' },
        bodyText: json({ id: 'cm7note0000vic91k2m9x1p', ...body }),
      }
    }
    return { status: 404, exchangeId: `hx${sends.length}`, headers: {}, bodyText: '' }
  }
  const live = createLiveEntityFactory({
    runId,
    personaLedger: new PersonaObjectLedger(),
    wireCatalog: null,
    vault: null,
    allowedOrigins: [ORIGIN],
    transport,
    mintCanary: () => 'unused',
  })
  const frame: ExploreCapturedFrame = {
    captureId: 'cw-note-create',
    operationKey: 'POST /api/notes',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/notes',
    replayHeaders: {
      'content-type': 'application/json',
      'x-team-id': 't1',
      authorization: 'Bearer persona-token',
    },
    concreteBody: { title: 'Quarterly planning notes for the team', pinned: false },
    exchangeIds: ['hx0'],
  }
  let canarySeq = 0
  const host = {
    factory: live.port,
    personas: [
      { handle: 'vic', tenantRef: 't1' },
      { handle: 'att', tenantRef: 't2' },
    ],
    ownerPersonas: ['vic'],
    targetOrigins: [ORIGIN],
    store: {
      list: () => [frame],
      get: (id: string) => (id === frame.captureId ? frame : undefined),
    },
    send: transport,
    mintCanary: () => `kovo_tc_fork_${(canarySeq += 1)}`,
  }
  const out = await setupVictimViaFactory(host, { captureId: 'cw-note-create' })
  assert.equal(out.ok, true, json(out))
  assert.ok('entityId' in out)
  assert.equal(out.entityId, 'cm7note0000vic91k2m9x1p')
  const create = sends.find(s => s.method === 'POST')!
  assert.equal(create.principalId, 'vic')
  assert.equal(create.path, '/api/notes')
  assert.equal(create.headers['x-team-id'], 't1', 'tenant header forked')
  assert.equal(
    create.headers.authorization,
    undefined,
    'captured credential dropped (broker re-binds the victim)',
  )
  const sentBody = JSON.parse(create.body ?? '{}') as { title: string; pinned: boolean }
  assert.ok(sentBody.title.includes(out.canary), 'canary rides the top-ranked free-text leaf')
  assert.equal(sentBody.pinned, false, 'non-text leaves replay verbatim')
  const reg = getRunCanaryRegistry(runId)
  const bound = Array.from({ length: 500 }, (_, i) =>
    reg.lookup(`repl_setup:${i + 1}`, out.canary),
  ).find(Boolean)
  assert.equal(
    bound?.entityId,
    'cm7note0000vic91k2m9x1p',
    'minted id bound in the run RunCanaryRegistry',
  )
  const noKind = await setupVictimViaFactory(
    { ...host, store: { list: () => [], get: () => undefined } },
    {},
  )
  assert.deepEqual(noKind, { ok: false, reasonCode: 'kind_required', persona: 'vic' })
  assert.equal((await setupVictimViaFactory(host, { captureId: 'cw-gone' })).ok, false)
})

// ===== 3. http_send({ forkFrom }) + Mode C reproducer { captureId } =====

function forkSources(): CapturedForkSources {
  const factLog = new HostFactLog()
  factLog.recordExchange({
    exchangeId: 'hx-gql',
    seq: 1,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    status: 200,
    requestHeaders: { 'content-type': 'application/json', cookie: 'sid=s' },
    rawRequestBody: json({
      query: 'query Doc($id: ID!) { doc(id: $id) { id } }',
      variables: { id: 'd-1' },
    }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: json({ data: { doc: { id: 'd-1' } } }),
    actor: 'vic',
  })
  const vaultFrame = {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/docs/d-1',
    requestHeaders: {
      'content-type': 'application/json',
      'x-team-id': 't1',
      authorization: 'Bearer t',
    },
    rawRequestBody: json({ title: 'draft', docId: 'd-1' }),
    entityIds: ['d-1'],
    pathTemplate: '/api/docs/:id',
    pathTruncated: false,
  }
  return {
    vault: {
      getById: (id: string) => (id === 'cw-doc' ? vaultFrame : undefined),
    } as CapturedForkSources['vault'],
    factLog,
  }
}

test('http_send forkFrom: vault capture then fact-log exchange, swapEntityId rebinding, typed failures', () => {
  const props = HTTP_SEND_TOOL.parameters.properties as Record<string, unknown>
  for (const k of ['forkFrom', 'patch', 'swapEntityId'])
    assert.ok(k in props, `http_send schema carries ${k}`)
  const src = forkSources()
  const swapped = resolveCapturedFork(src, 'cw-doc', {
    swapEntityId: { to: 'd-2' },
    patch: { title: 'edited' },
  })
  assert.ok(swapped.ok, json(swapped))
  assert.equal(swapped.request.method, 'PATCH')
  assert.equal(swapped.request.path, '/api/docs/d-2')
  assert.deepEqual(JSON.parse(swapped.request.body!), { title: 'edited', docId: 'd-2' })
  assert.equal(swapped.request.headers['x-team-id'], 't1')
  assert.equal(swapped.request.headers.authorization, undefined)
  const fromLog = resolveCapturedFork(src, 'hx-gql', { patch: { 'variables.id': 'd-9' } })
  assert.ok(fromLog.ok, json(fromLog))
  assert.equal(fromLog.request.path, '/graphql')
  assert.equal(fromLog.request.headers.cookie, undefined)
  assert.equal(
    (JSON.parse(fromLog.request.body!) as { variables: { id: string } }).variables.id,
    'd-9',
  )
  const unknown = resolveCapturedFork(src, 'nope', {})
  assert.equal(unknown.ok ? '' : unknown.errorCode, 'UNKNOWN_CAPTURE')
  const unbound = resolveCapturedFork(src, 'cw-doc', {
    swapEntityId: { from: 'zz-404', to: 'd-2' },
  })
  assert.equal(unbound.ok ? '' : unbound.errorCode, 'FORK_SWAP_UNBOUND')
})

test('verify_finding Mode C reproducer steps accept { captureId, patch, swapEntityId } beside literal steps', () => {
  const stepProps = (
    VERIFY_FINDING_PI_TOOL.parameters.properties as Record<
      string,
      { items?: { properties?: object } }
    >
  ).reproducer
  assert.ok(json(stepProps).includes('captureId'), 'reproducer step schema carries captureId')
  const src = forkSources()
  const ok = resolveReproducerCaptureSteps(
    [
      { principalId: 'vic', origin: ORIGIN, method: 'GET', path: '/api/docs/d-1' },
      {
        principalId: 'att',
        origin: ORIGIN,
        captureId: 'cw-doc',
        swapEntityId: { to: 'd-1' },
        patch: { title: 'x' },
      },
    ],
    src,
  )
  assert.ok(ok.ok, json(ok))
  assert.deepEqual(
    ok.steps.map(s => [s.principalId, s.method, s.path]),
    [
      ['vic', 'GET', '/api/docs/d-1'],
      ['att', 'PATCH', '/api/docs/d-1'],
    ],
  )
  assert.equal(ok.steps[1]!.headers?.authorization, undefined)
  const incomplete = resolveReproducerCaptureSteps([{ principalId: 'vic', origin: ORIGIN }], src)
  assert.equal(incomplete.ok ? '' : incomplete.errorCode, 'REPRODUCER_STEP_INCOMPLETE')
  const missing = resolveReproducerCaptureSteps(
    [{ principalId: 'vic', origin: ORIGIN, captureId: 'gone' }],
    src,
  )
  assert.ok(
    !missing.ok && missing.errorCode === 'UNKNOWN_CAPTURE' && missing.message.startsWith('step 0:'),
  )
})

// ===== 4. inspect_exchange spill =====

test('inspect_exchange falls back to the durable run exchange record on a body-ring miss', () => {
  const ring = {
    exchangeId: 'e1',
    hostExchangeId: 'hx-old',
    method: 'GET',
    path: '/api/docs/d-1',
    origin: ORIGIN,
    status: 200,
    personaId: 'vic',
  }
  const exchangeIndex = new ArmedExchangeIndex()
  exchangeIndex.add(ring as unknown as Parameters<ArmedExchangeIndex['add']>[0])
  const ctx = { exchanges: [ring], exchangeIndex } as unknown as Parameters<
    typeof executeInspectExchange
  >[0]
  const spilled = (id: string) =>
    id === 'hx-old' || id === 'hx-evicted'
      ? {
          ...{
            method: 'GET',
            path: '/api/docs/d-1',
            origin: ORIGIN,
            status: 200,
            principalId: 'vic',
          },
          ...{
            responseHeaders: { 'content-type': 'application/json' },
            body: json({ id: 'd-1', title: 'kept' }),
          },
        }
      : undefined
  const viaRing = executeInspectExchange(ctx, { exchangeId: 'e1' }, parseResponseJson, spilled)
  assert.match(viaRing, /run_exchange_record/)
  assert.match(viaRing, /kept/)
  const evicted = executeInspectExchange(
    ctx,
    { exchangeId: 'hx-evicted' },
    parseResponseJson,
    spilled,
  )
  assert.match(evicted, /kept/)
  assert.doesNotMatch(evicted, /BODY_NOT_CAPTURED|UNKNOWN_EXCHANGE_ID/)
  const absent = executeInspectExchange(ctx, { exchangeId: 'hx-none' }, parseResponseJson, spilled)
  assert.match(absent, /UNKNOWN_EXCHANGE_ID/)
  assert.match(
    executeInspectExchange(ctx, { exchangeId: 'e1' }, parseResponseJson),
    /BODY_NOT_CAPTURED/,
  )
})

// ===== 5. D8 / D9 witness alignment =====

let seq = 0
function step(a: {
  persona: string
  method: string
  path: string
  body?: unknown
  headers?: Record<string, string>
  resHeaders?: Record<string, string>
  resBody?: string
}): TraceStep {
  seq += 1
  const headers = a.headers ?? (a.body !== undefined ? { 'content-type': 'application/json' } : {})
  const rawRequestBody = a.body === undefined ? null : json(a.body)
  const fact = {
    ...{
      exchangeId: `x${seq}`,
      seq,
      origin: ORIGIN,
      method: a.method,
      pathAndQuery: a.path,
      status: 200,
    },
    ...{
      requestHeaders: headers,
      rawRequestBody,
      rawResponseBody: a.resBody ?? null,
      actor: a.persona,
    },
    responseHeaders: a.resHeaders ?? { 'content-type': 'application/json' },
  } as HostExchangeFact
  const tpl = decodeTemplate({
    ...{ origin: ORIGIN, method: a.method, path: a.path, headers },
    ...(rawRequestBody !== null ? { body: rawRequestBody } : {}),
  })
  return { fact, persona: a.persona, tpl }
}
const READ_ACTION = 'a1'.repeat(20) + 'beef'
const WRITE_ACTION = 'b2'.repeat(20) + 'cafe'
const ACTION_HEADERS = (id: string): Record<string, string> => ({
  accept: 'text/x-component',
  'content-type': 'text/plain;charset=UTF-8',
  'next-action': id,
})
const FLIGHT = { 'content-type': 'text/x-component' }
const flightBody = (row: unknown): string => `0:{"a":"$@1","f":"","b":"build-1"}\n1:${json(row)}\n`

test('D8: whole-token minted-id match ignores the tRPC batch flag; creates out-rank read-shaped Flight actions', () => {
  const batched = step({
    persona: 'vic',
    method: 'GET',
    path: `/api/trpc/doc.get?batch=1&input=${json({ 0: { json: { id: 12 } } })}`,
  })
  assert.equal(requestCarriesId(batched, '1'), false, '`?batch=1` never carries PK 1')
  assert.equal(requestCarriesId(batched, '12'), true)
  const entityId = 'cm0entityvictim0001'
  const create = step({
    persona: 'vic',
    method: 'POST',
    path: '/boards',
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ title: 'Quarterly planning board for the team' }],
    resHeaders: FLIGHT,
    resBody: flightBody({ id: entityId, title: 'Quarterly planning board for the team' }),
  })
  const list = step({
    persona: 'vic',
    method: 'POST',
    path: '/boards',
    headers: ACTION_HEADERS(READ_ACTION),
    body: [{ scopeId: 'clq4scopea0000vic7k2m9x1p' }],
    resHeaders: FLIGHT,
    resBody: flightBody([{ id: entityId, title: 'Quarterly planning board for the team' }]),
  })
  const terminal = step({
    persona: 'att',
    method: 'POST',
    path: '/boards',
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ id: entityId, title: 'Edited' }],
    resHeaders: FLIGHT,
    resBody: flightBody({ id: entityId, title: 'Edited' }),
  })
  const found = resolveVictimBackSetup({
    personas: new Map(),
    steps: [list, terminal],
    terminal,
    earlierWrites: [create, list],
    uncitedOk: () => [],
    attackerOwned: () => new Set(),
    tenantHeadersByTenant: new Map(),
  })
  assert.equal(
    found?.fact.exchangeId,
    create.fact.exchangeId,
    'the free-text create, not the later list read',
  )
})

test('D9: read-shaped Next-Action captured frames are readbacks; bare tRPC `id` reads canonicalize', () => {
  const terminal = step({
    persona: 'att',
    method: 'POST',
    path: '/boards/b-1',
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ id: 'cm0entityvictim0001', title: 'Edited' }],
    resHeaders: FLIGHT,
    resBody: flightBody({ ok: true }),
  })
  const capturedRead = {
    ...{
      captureId: 'cw-flight-read',
      persona: 'vic',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/boards/b-1',
    },
    ...{
      requestHeaders: ACTION_HEADERS(READ_ACTION),
      rawRequestBody: json([{ id: 'cm0entityvictim0001' }]),
    },
    ...{ status: 200, responseHeaders: FLIGHT },
    rawResponseBody: flightBody({ id: 'cm0entityvictim0001', title: 'Quarterly planning board' }),
  }
  const picked = pickCapturedReadback(
    { capturedReadTemplates: () => [capturedRead], personas: new Map([['vic', {} as never]]) },
    {
      terminal,
      isReadPersona: p => p === 'vic',
      allow: undefined,
      anchored: () => true,
      ctx: { victimPersona: 'vic', responseValues: () => new Set(), created: [] },
    },
  )
  assert.equal(picked?.fact.exchangeId, 'cw-flight-read')
  const trpcIn = (id: number) =>
    `/api/trpc/doc.update?batch=1&input=${encodeURIComponent(json({ 0: { json: { id } } }))}`
  const write = step({
    persona: 'att',
    method: 'POST',
    path: '/api/trpc/doc.update?batch=1',
    body: { 0: { json: { id: 42, title: 'x' } } },
  })
  const read = step({
    persona: 'vic',
    method: 'GET',
    path: trpcIn(11).replace('doc.update', 'doc.get'),
  })
  const out = canonicalizeReadbackTemplate(read, {
    terminal: write,
    targetIds: ['42'],
    anchoredIds: new Set(),
    sameOpIds: new Set(),
    scopeIds: new Set(),
  })
  assert.notEqual(out, read, 'bare `id` on the same transport rebinds onto the target id')
  assert.ok(out.tpl.tree.leaves.some(l => String(l.value) === '42'))
})
