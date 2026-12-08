/**
 * C34 W2-B `$0` executable CAM recipe E2E (`C34-E7`, `C34-E8`, `C34-E9`): hermetic loopback, defensive control-vs-
 * variant verification over 5 protocols (REST JSON, GraphQL single + multi-mount, tRPC SuperJSON, Next.js Server Action,
 * REST multipart), each served as a vulnerable twin AND a clean reference twin (tenant-scoped).
 *
 * Path under test (no stubs between the coordinator and the kernel): the production `SwarmCoordinator` -> Turn-0
 * `SwarmBlueprintTurn0Lane` -> `BlueprintRecipeExecutor` (recipe materialization, persona binding from structured
 * principals, tRPC envelope from the Plane-1 `CapturedWireVault`) -> the swarm tool executor -> `executeVerifyFinding`
 * -> the untouched confirmation kernel (`tenancy_canary`, 2x witness replay). The tool executor mirrors the
 * `option7-coordinator` relay (a verified summary carries `confirmedFinding`). Hunters are fake drivers whose turns
 * are counted per `bp/*` unit: a `$0` settlement uses zero hunter turns. Verify deps mirror `live-adapters`: the live
 * entity factory, persona ledger and Plane-1 captured read templates (filled by real victim traffic).
 * Shapes: REST / GraphQL / Server Action cross-tenant reads (setup-step refs), a tRPC SuperJSON query whose id slot binds
 * from the victim's ledger slice (the factory re-seeds it per round), a REST multipart cross-tenant write (the witness
 * synthesizes the after-read).
 *   - vulnerable twins: 5/5 confirm at `$0`; 0 `claims_missing`, 0 `host_claim_needs_exchange_trace`;
 *   - clean twins: 0/5 FP, every unit settles `refuted` with zero confirmed findings (the `$0` `refuted_clean`
 *     settlement is a `todo` until the Turn-0 lane forwards the denial status);
 *   - repair: a malformed (422) recipe wakes ONE Turn-1 hunter carrying the structured `Turn0RecipeDiagnostic` and the
 *     repaired `verify_finding` confirms (never a false refutation).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { createLiveEntityFactory } from '../src/server/engine/live-adapters.ts'
import type {
  CamRecipeStep,
  CamVerificationRecipeV1,
} from '../src/server/engine/code-auditor-recipe.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import {
  BLUEPRINT_HUNTER_REPAIR_EVENT,
  BLUEPRINT_OUTCOME_SETTLED_EVENT,
} from '../src/server/engine/swarm-blueprint-settlement.ts'
import { blueprintTurn0Ports } from '../src/server/engine/swarm-blueprint-turn0.ts'
import { SwarmCoordinator } from '../src/server/engine/swarm-coordinator.ts'
import type { SwarmToolOutcome, SwarmWorkerAction } from '../src/server/engine/swarm-worker.ts'
import {
  executeVerifyFinding,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Twin = 'vulnerable' | 'clean'
type Protocol = 'rest_json' | 'graphql' | 'trpc_superjson' | 'next_action' | 'rest_multipart'

const VICTIM = 'p_org_a_owner'
const ATTACKER = 'p_org_b_owner'
const TENANT_OF: Readonly<Record<string, string>> = { [VICTIM]: 'org-a', [ATTACKER]: 'org-b' }
const ACTION_ID = '7f3a9c0d1e2b4a5c6d7e8f90a1b2c3d4e5f6a7b8'
const GQL_MOUNTS: ReadonlySet<string> = new Set(['/graphql', '/api/graphql'])

// ---- Hermetic multi-protocol fixture (one doc store; the clean twin scopes every read to the caller's tenant).

interface Doc {
  readonly id: string
  readonly tenant: string
  readonly title: string
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

function multipartFields(raw: string): Rec {
  const out: Rec = {}
  for (const m of raw.matchAll(/name="([^"]+)"\r\n\r\n([^\r]*)\r\n/g)) out[m[1]!] = m[2]!
  return out
}

async function startTwin(twin: Twin) {
  const docs = new Map<string, Doc>()
  let seq = 4100
  const create = (tenant: string, title: unknown): Doc | null => {
    if (typeof title !== 'string' || !title) return null
    const doc = { id: `doc_${(seq += 7)}`, tenant, title }
    docs.set(doc.id, doc)
    return doc
  }
  /** The ONE read guard the twins differ on: the clean twin enforces the caller's tenant. */
  const read = (tenant: string, id: unknown): Doc | 'denied' | null => {
    const doc = docs.get(String(id ?? ''))
    if (!doc) return null
    return twin === 'clean' && doc.tenant !== tenant ? 'denied' : doc
  }
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const send = (status: number, body: unknown, type = 'application/json') => {
      res.statusCode = status
      res.setHeader('content-type', type)
      res.end(typeof body === 'string' ? body : JSON.stringify(body))
    }
    void (async () => {
      const raw = await readBody(req)
      const tenant = TENANT_OF[String(req.headers['x-user'] ?? '')]
      if (!tenant) return send(401, { error: 'authentication required' })
      const url = new URL(req.url ?? '/', 'http://twin.local')
      const method = (req.method ?? 'GET').toUpperCase()
      const p = url.pathname
      // REST JSON
      if (method === 'POST' && p === '/api/docs') {
        const doc = create(tenant, (JSON.parse(raw || '{}') as Rec).title)
        return doc ? send(201, doc) : send(422, { error: 'title is required' })
      }
      const restRead = /^\/api\/docs\/([^/]+)$/.exec(p)
      if (method === 'GET' && restRead) {
        const doc = read(tenant, restRead[1])
        if (doc === 'denied') return send(403, { error: 'forbidden' })
        return doc ? send(200, doc) : send(404, { error: 'not found' })
      }
      // REST multipart rename (a write by path id; the multipart `title` field is required)
      const rename = /^\/api\/docs\/([^/]+)\/rename$/.exec(p)
      if (method === 'POST' && rename) {
        const ct = String(req.headers['content-type'] ?? '')
        if (!ct.startsWith('multipart/form-data')) return send(415, { error: 'multipart required' })
        const fields = multipartFields(raw)
        if (typeof fields.title !== 'string' || !fields.title)
          return send(422, { error: 'title is required' })
        const doc = read(tenant, rename[1])
        if (doc === 'denied') return send(403, { error: 'forbidden' })
        if (!doc) return send(404, { error: 'not found' })
        const renamed = { ...doc, title: fields.title }
        docs.set(doc.id, renamed)
        return send(200, renamed)
      }
      // GraphQL (two mounts serve the same schema)
      if (method === 'POST' && GQL_MOUNTS.has(p)) {
        const { query = '', variables = {} } = JSON.parse(raw || '{}') as {
          query?: string
          variables?: Rec
        }
        if (/\bcreateDoc\b/.test(query)) {
          const doc = create(tenant, variables.title)
          return send(200, { data: { createDoc: doc } })
        }
        const doc = read(tenant, variables.id)
        if (doc === 'denied')
          return send(200, {
            data: { doc: null },
            errors: [{ message: 'not allowed', extensions: { code: 'FORBIDDEN' } }],
          })
        return send(200, { data: { doc } })
      }
      // tRPC (SuperJSON envelope)
      if (method === 'POST' && p === '/api/trpc/doc.create') {
        const input = ((JSON.parse(raw || '{}') as Rec).json ?? {}) as Rec
        const doc = create(tenant, input.title)
        return doc
          ? send(200, { result: { data: { json: doc } } })
          : send(400, { error: { json: { code: 'BAD_REQUEST' } } })
      }
      if (method === 'POST' && p === '/api/trpc/doc.rename') {
        const input = ((JSON.parse(raw || '{}') as Rec).json ?? {}) as Rec
        if (typeof input.title !== 'string' || !input.title)
          return send(400, { error: { json: { data: { code: 'BAD_REQUEST' } } } })
        const doc = read(tenant, input.id)
        if (doc === 'denied')
          return send(403, {
            error: { json: { message: 'forbidden', data: { code: 'FORBIDDEN' } } },
          })
        if (!doc) return send(404, { error: { json: { data: { code: 'NOT_FOUND' } } } })
        const renamed = { ...doc, title: input.title }
        docs.set(doc.id, renamed)
        return send(200, { result: { data: { json: renamed } } })
      }
      if (method === 'GET' && p === '/api/trpc/doc.get') {
        const input = (JSON.parse(url.searchParams.get('input') ?? '{}') as Rec).json as Rec
        const doc = read(tenant, input?.id)
        if (doc === 'denied')
          return send(403, {
            error: { json: { message: 'forbidden', data: { code: 'FORBIDDEN' } } },
          })
        return doc
          ? send(200, { result: { data: { json: doc } } })
          : send(404, { error: { json: { data: { code: 'NOT_FOUND' } } } })
      }
      // Next.js Server Action (`next-action` header, JSON args, RSC Flight response)
      if (method === 'POST' && p === '/dashboard' && req.headers['next-action'] === ACTION_ID) {
        const [id] = JSON.parse(raw || '[]') as unknown[]
        const doc = read(tenant, id)
        if (doc === 'denied') return send(403, { error: 'forbidden' })
        const flight = `0:{"a":"$@1","f":"","b":"build"}\n1:${JSON.stringify(doc)}\n`
        return send(200, flight, 'text/x-component')
      }
      // The Server Action's page: an RSC GET renders only the caller's own docs.
      if (method === 'GET' && p === '/dashboard') {
        const own = [...docs.values()].filter(d => d.tenant === tenant)
        return send(
          200,
          `0:${JSON.stringify(['$', 'main', null, { docs: own }])}\n`,
          'text/x-component',
        )
      }
      return send(404, { error: 'no route' })
    })().catch(() => send(500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

// ---- Recipes (typed `kovo.cam.recipe/v1`, exactly as the Code Auditor streams them).

const DEFECT: CamVerificationRecipeV1['defect'] = {
  vulnClass: 'idor',
  oracle: 'tenancy_canary',
  verifyMode: 'witness_replay',
  proveMethod: 'isolation',
  attackerRole: 'cross_tenant_member',
}

function recipeOf(
  protocol: Protocol,
  o: { readonly mount?: string; readonly malformed?: boolean } = {},
): CamVerificationRecipeV1 {
  const base: Pick<
    CamVerificationRecipeV1,
    'schema' | 'defect' | 'guardAnchor' | 'cleanTwinFalsifier'
  > = {
    schema: 'kovo.cam.recipe/v1',
    defect: DEFECT,
    guardAnchor: {
      sinkFile: `src/${protocol}/docs.ts`,
      sinkLine: 12,
      handlerSymbol: 'readDoc',
      traceChain: [],
      guardChain: [],
      guardGapKind: 'missing_tenant_scope',
    },
    cleanTwinFalsifier: {
      dominatingPredicateKind: 'tenant_scope_filter',
      expectedCleanBehavior: 'cross-tenant read is denied',
    },
  }
  const restCreate: CamRecipeStep = {
    actor: 'victim',
    method: 'POST',
    endpoint: '/api/docs',
    body: { title: 'quarterly plan' },
  }
  switch (protocol) {
    case 'rest_json':
      return {
        ...base,
        wireTarget: { transport: 'rest', method: 'GET', endpoint: '/api/docs/{{step0.id}}' },
        requestTemplate: { contentType: 'none' },
        prereqSteps: [restCreate],
      }
    case 'rest_multipart':
      // Write IDOR: the attacker's multipart rename of the victim's doc.
      return {
        ...base,
        wireTarget: {
          transport: 'rest',
          method: 'POST',
          endpoint: '/api/docs/{{step0.id}}/rename',
        },
        requestTemplate: {
          contentType: 'multipart',
          // A malformed draft names the wrong field: the target answers 422 (shape error, never denial).
          body: o.malformed ? { name: 'renamed by peer' } : { title: 'renamed by peer' },
        },
        // Victim create + before-read; the attacker write is the terminal (the witness synthesizes the after-read).
        prereqSteps: [
          restCreate,
          { actor: 'victim', method: 'GET', endpoint: '/api/docs/{{step0.id}}' },
        ],
      }
    case 'graphql': {
      const mount = o.mount ?? '/graphql'
      return {
        ...base,
        wireTarget: { transport: 'graphql', method: 'POST', endpoint: mount, operation: 'doc' },
        requestTemplate: {
          contentType: 'json',
          graphql: {
            document: 'query Doc($id: ID!) { doc(id: $id) { id title } }',
            operationName: 'Doc',
            variables: { id: '{{step0.data.createDoc.id}}' },
          },
        },
        prereqSteps: [
          {
            actor: 'victim',
            method: 'POST',
            endpoint: mount,
            body: {
              query: 'mutation C($title: String!) { createDoc(title: $title) { id title } }',
              variables: { title: 'quarterly plan' },
            },
          },
        ],
      }
    }
    case 'trpc_superjson':
      // SuperJSON query read; the id slot binds from the victim's persona-ledger slice (the factory re-seeds it).
      return {
        ...base,
        wireTarget: { transport: 'trpc', method: 'GET', endpoint: '/api/trpc/doc.get' },
        requestTemplate: {
          contentType: 'json',
          trpc: { procedure: 'doc.get', kind: 'query', input: { id: '{docId}' } },
        },
        prereqSteps: [],
      }
    case 'next_action':
      return {
        ...base,
        wireTarget: {
          transport: 'next_action',
          method: 'POST',
          endpoint: '/dashboard',
          operation: ACTION_ID,
        },
        requestTemplate: { contentType: 'json', nextActionArgs: ['{{step0.id}}'] },
        prereqSteps: [restCreate],
      }
  }
}

// ---- Real swarm + real verify_finding harness.

function principalsOf(origin: string): GridPrincipal[] {
  const p = (id: string): GridPrincipal => ({
    id,
    tenantId: TENANT_OF[id]!,
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
    originAllowlist: [origin],
  })
  return [
    p(VICTIM),
    p(ATTACKER),
    { ...p('anon'), tenantId: '', privilegeTier: 'anon', originAllowlist: [] },
  ]
}

function personasOf(origin: string): Map<string, ResolvedPersona> {
  return new Map(
    [VICTIM, ATTACKER].map(id => [
      id,
      {
        id,
        handle: id,
        roleLabel: `${id} (${TENANT_OF[id]} owner)`,
        tenantRef: TENANT_OF[id],
        privilege: 'owner',
        originAllowlist: [origin],
        authKind: 'header',
        headerName: 'X-User',
        secret: id,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
}

interface Run {
  readonly verdicts: VerifyFindingOutcome[]
  readonly verifyWorkers: string[]
  /** LLM turns spent by hunters on `bp/*` units (`$0` Turn-0 settlement => 0). */
  readonly hunterTurnsUsed: number
  readonly hunterKickoffs: string[]
  readonly confirmedFindings: number
  readonly bp: { confirmed: number; refuted: number; launched: number }
  readonly settled: { outcome: unknown; stopReason: unknown; refutationSource: unknown }[]
  readonly turn0: Readonly<Rec>[]
  readonly repairs: Readonly<Rec>[]
}

const BP_BRIEF_RE = /Exploit Blueprint recipe \(kovo\.cam\.recipe\/v1/

type HunterScript = (kickoff: string, origin: string) => SwarmWorkerAction | null

let runSeq = 0
async function runSwarm(
  origin: string,
  recipes: readonly CamVerificationRecipeV1[],
  hunter: HunterScript = () => null,
): Promise<Run> {
  const personas = personasOf(origin)
  const factLog = new HostFactLog()
  let hx = 0
  const transport = async (req: {
    origin: string
    method: string
    path: string
    headers: Record<string, string>
    body?: string
    principalId?: string
  }) => {
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers: {
        ...req.headers,
        ...(req.principalId && personas.has(req.principalId) ? { 'x-user': req.principalId } : {}),
      },
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_c34_${(hx += 1)}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
  const verdicts: VerifyFindingOutcome[] = []
  const verifyWorkers: string[] = []
  const hunterKickoffs: string[] = []
  const events: { kind: string; detail: Readonly<Rec> }[] = []
  let hunterTurnsUsed = 0
  const bpHunters = new Set<string>()
  let findingSeq = 0
  // Plane-1 Phase-0 capture: the victim's working traffic lands in the CapturedWireVault (entity-factory recipes,
  // witness readback templates, the host-observed tRPC SuperJSON envelope) and its ids in the persona ledger.
  const vault = new CapturedWireVault()
  const personaLedger = new PersonaObjectLedger({ principals: principalsOf(origin) })
  const capture = async (method: string, path: string, body?: unknown) => {
    const headers: Record<string, string> =
      body === undefined ? {} : { 'content-type': 'application/json' }
    const requestBody = body === undefined ? undefined : JSON.stringify(body)
    const res = await transport({
      origin,
      method,
      path,
      headers,
      ...(requestBody ? { body: requestBody } : {}),
      principalId: VICTIM,
    })
    vault.record({
      origin,
      method,
      path,
      requestHeaders: headers,
      ...(requestBody ? { requestBody } : {}),
      responseStatus: res.status,
      responseHeaders: res.headers,
      responseBody: res.bodyText,
      personaLabel: VICTIM,
    })
    return JSON.parse(res.bodyText) as Rec
  }
  const seen = (await capture('POST', '/api/docs', { title: 'harvested plan' })) as unknown as Doc
  await capture('GET', `/api/docs/${seen.id}`)
  const seenTrpc = await capture('POST', '/api/trpc/doc.create', {
    json: { title: 'harvested plan' },
  })
  const trpcId = String(((seenTrpc.result as Rec).data as Rec & { json: Doc }).json.id)
  await capture(
    'GET',
    `/api/trpc/doc.get?input=${encodeURIComponent(JSON.stringify({ json: { id: trpcId } }))}`,
  )
  for (const id of [seen.id, trpcId])
    personaLedger.record({
      resourceId: id,
      entityKind: 'doc',
      ownerPersona: VICTIM,
      tenant: TENANT_OF[VICTIM]!,
      role: 'owner',
      fieldName: 'id',
      mintSource: 'resource_harvest',
      origin,
    })
  let canarySeq = 0
  const live = createLiveEntityFactory({
    runId: `bp-recipe-twins-${(runSeq += 1)}`,
    personaLedger,
    wireCatalog: null,
    vault,
    allowedOrigins: [origin],
    transport: req => transport(req),
    mintCanary: () => `kovo_tc_c34_${runSeq}_${(canarySeq += 1)}`,
  })
  const blackboard = new SwarmBlackboard()
  const coordinator = new SwarmCoordinator({
    runId: `bp-recipe-twins-${origin}`,
    origins: [origin],
    routes: [],
    knowledge: buildAppKnowledgeIndex({ routes: [] }),
    blackboard,
    driver: async req => {
      const kickoff = String(req.messages[0]?.content ?? '')
      // A `bp/*` hunter's kickoff carries the typed recipe brief; the origin seed hunter (`/`) is not a blueprint turn.
      if (req.turn === 1 && BP_BRIEF_RE.test(kickoff)) {
        bpHunters.add(req.workerId)
        hunterKickoffs.push(kickoff)
      }
      if (bpHunters.has(req.workerId)) hunterTurnsUsed += 1
      const action = req.turn === 1 && bpHunters.has(req.workerId) ? hunter(kickoff, origin) : null
      return { actions: [action ?? { tool: 'complete', callId: `c${req.turn}`, reason: 'done' }] }
    },
    // The production relay shape (`option7-coordinator`): verify_finding -> executeVerifyFinding -> kernel.
    executeTool: async (workerId, action): Promise<string | SwarmToolOutcome> => {
      if (action.tool !== 'verify_finding') return JSON.stringify({ ok: true })
      verifyWorkers.push(workerId)
      const { tool: _tool, callId: _callId, ...args } = action
      const v = await executeVerifyFinding(args as VerifyFindingArgs, {
        factLog,
        personas,
        transport,
        allowedOrigins: [origin],
        observedTenantHeaders: [],
        personaLedger,
        entityFactory: live.port,
        capturedReadTemplates: () =>
          vault.listReplayable().filter(f => !f.isMutation && f.status >= 200 && f.status < 300),
      })
      verdicts.push(v)
      if (!v.verified) return JSON.stringify({ tool: 'verify_finding', confirmed: false, ...v })
      const findingId = `vf_c34_${(findingSeq += 1)}`
      const target = (args as VerifyFindingArgs).reproducer?.at(-1)
      return {
        result: JSON.stringify({ tool: 'verify_finding', confirmed: true, ...v, findingId }),
        confirmedFinding: {
          findingId,
          origin,
          method: target?.method ?? 'GET',
          pathTemplate: target?.path.split('?')[0] ?? '/',
          oracle: v.oracleId,
          summary: v.reason,
        },
      }
    },
    transcript: {
      recordTurn: () => undefined,
      flush: async () => undefined,
      turnsWritten: () => 0,
    },
    blueprintTurn0: blueprintTurn0Ports({
      principals: principalsOf(origin),
      personaLedger,
      capturedWireVault: vault,
    }),
    hunterPoolMin: 1,
    hunterPoolMax: 2,
    maxTotalTurns: 40,
    onEvent: (kind, detail) => void events.push({ kind, detail }),
  })
  coordinator.start()
  for (const r of recipes) {
    const queued = blackboard.enqueueBlueprintUnit({
      vulnClass: r.defect.vulnClass,
      origin,
      method: r.wireTarget.method,
      endpoint: r.wireTarget.endpoint,
      sinkFile: r.guardAnchor.sinkFile,
      emittedBy: 'code_auditor-1',
      recipe: r,
    })
    assert.equal(
      queued.enqueued,
      true,
      `${r.wireTarget.transport} ${r.wireTarget.endpoint} enqueued`,
    )
  }
  await coordinator.whenIdle()
  const result = coordinator.result()
  const of = (kind: string) => events.filter(e => e.kind === kind).map(e => e.detail)
  return {
    verdicts,
    verifyWorkers,
    hunterTurnsUsed,
    hunterKickoffs,
    confirmedFindings: result.confirmedFindings.length,
    bp: result.blueprintVerification,
    settled: of(BLUEPRINT_OUTCOME_SETTLED_EVENT).map(d => ({
      outcome: d.outcome,
      stopReason: d.stopReason,
      refutationSource: d.refutationSource,
    })),
    turn0: of('swarm.blueprint.turn0_executed'),
    repairs: of(BLUEPRINT_HUNTER_REPAIR_EVENT),
  }
}

const failureCodes = (run: Run): string[] =>
  run.verdicts.flatMap(v => (v.verified ? [] : [v.failureCode]))

const PROTOCOL_RECIPES: readonly {
  readonly protocol: Protocol
  readonly recipe: CamVerificationRecipeV1
}[] = [
  { protocol: 'rest_json', recipe: recipeOf('rest_json') },
  { protocol: 'graphql', recipe: recipeOf('graphql', { mount: '/api/graphql' }) },
  { protocol: 'trpc_superjson', recipe: recipeOf('trpc_superjson') },
  { protocol: 'next_action', recipe: recipeOf('next_action') },
  { protocol: 'rest_multipart', recipe: recipeOf('rest_multipart') },
]

describe('C34 executable recipes: 5-protocol Turn-0 loopback through the real swarm and kernel', () => {
  for (const { protocol, recipe } of PROTOCOL_RECIPES) {
    it(`${protocol}: vulnerable twin confirms at $0 (zero hunter turns, untouched kernel)`, async () => {
      const run = await runSwarm(await startTwin('vulnerable'), [recipe])
      assert.deepEqual(
        run.turn0.map(d => [d.outcome, d.transport]),
        [['confirmed', recipe.wireTarget.transport]],
        JSON.stringify(run.verdicts),
      )
      assert.equal(run.hunterTurnsUsed, 0, 'hunterTurnsUsed === 0')
      assert.equal(run.confirmedFindings, 1)
      assert.deepEqual(run.bp, { ...run.bp, confirmed: 1, refuted: 0, launched: 0 })
      assert.ok(run.verifyWorkers.every(w => /^blueprint_turn0-\d+$/.test(w)))
      const v = run.verdicts[0]!
      assert.ok(
        v.verified && v.mode === 'C' && v.oracleId === 'tenancy_canary' && v.roundsConfirmed >= 2,
      )
      assert.equal(failureCodes(run).filter(c => c === 'claims_missing').length, 0)
      assert.equal(failureCodes(run).filter(c => c === 'host_claim_needs_exchange_trace').length, 0)
    })

    it(`${protocol}: clean reference twin is 0 FP and settles refuted (Turn 0 never confirms)`, async () => {
      const run = await runSwarm(await startTwin('clean'), [recipe])
      assert.equal(run.confirmedFindings, 0, '0 FP on the clean twin')
      assert.equal(run.verdicts.filter(v => v.verified).length, 0)
      assert.deepEqual(
        run.bp,
        { ...run.bp, confirmed: 0, refuted: 1 },
        JSON.stringify([run.verdicts, run.turn0]),
      )
      assert.deepEqual(
        run.settled.map(s => [s.outcome, s.refutationSource]),
        [['refuted', 'turn0']],
      )
      assert.equal(run.turn0.length, 1)
      assert.notEqual(run.turn0[0]!.outcome, 'confirmed')
      assert.equal(failureCodes(run).filter(c => c === 'claims_missing').length, 0)
    })
  }

  it('aggregate: 5/5 vulnerable twins confirm at $0 and 0/5 clean twins FP in one swarm per twin', async () => {
    const recipes = PROTOCOL_RECIPES.map(r => r.recipe)
    const vuln = await runSwarm(await startTwin('vulnerable'), recipes)
    assert.equal(vuln.confirmedFindings, 5, JSON.stringify(vuln.turn0))
    assert.equal(vuln.bp.confirmed, 5)
    assert.equal(vuln.hunterTurnsUsed, 0, 'hunterTurnsUsed === 0')
    assert.deepEqual(failureCodes(vuln), [], 'no claims_missing / host_claim_needs_exchange_trace')
    const clean = await runSwarm(await startTwin('clean'), recipes)
    assert.equal(clean.confirmedFindings, 0, '0/5 FP')
    assert.equal(clean.bp.confirmed, 0)
    assert.equal(clean.bp.refuted, 5)
  })

  it(
    'clean twins settle refuted_clean at $0 (zero hunter turns) on the genuine 403 / GraphQL FORBIDDEN denial',
    {
      todo:
        'production gap: SwarmBlueprintTurn0Lane.verify hands the executor no probe receipt and the kernel ' +
        'responsePreview is "<status> <body>" (not JSON), so classifyTurn0Verdict never sees the denial status: ' +
        'every clean twin falls to repair_fallback and spends one hunter before settling refuted',
    },
    async () => {
      const clean = await runSwarm(
        await startTwin('clean'),
        PROTOCOL_RECIPES.map(r => r.recipe),
      )
      assert.deepEqual(
        clean.turn0.map(d => d.outcome),
        Array(5).fill('refuted_clean'),
      )
      assert.equal(clean.hunterTurnsUsed, 0, 'hunterTurnsUsed === 0')
    },
  )

  it('GraphQL multi-mount: the recipe on either mount of the same schema confirms', async () => {
    const run = await runSwarm(await startTwin('vulnerable'), [
      recipeOf('graphql', { mount: '/graphql' }),
      recipeOf('graphql', { mount: '/api/graphql' }),
    ])
    assert.equal(run.confirmedFindings, 2)
    assert.equal(run.hunterTurnsUsed, 0)
  })
})

describe('C34-E9 repair fallback: malformed recipe -> Turn-1 hunter with Turn0RecipeDiagnostic', () => {
  it('a 422 shape error never refutes: one repair hunter wakes with the receipt and its repaired verify confirms', async () => {
    const fixed = recipeOf('rest_multipart')
    const repairHunter: HunterScript = (kickoff, origin) => {
      if (!/Turn-0 recipe receipt/.test(kickoff)) return null
      // The repaired reproducer (the field named by the receipt's 422 excerpt), cited to the same kernel.
      return {
        tool: 'verify_finding',
        callId: 'repair_verify',
        oracle: 'tenancy_canary',
        reproducer: [
          {
            principalId: VICTIM,
            origin,
            method: 'POST',
            path: '/api/docs',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(fixed.prereqSteps[0]!.body),
          },
          { principalId: VICTIM, origin, method: 'GET', path: '/api/docs/{{step0.id}}' },
          {
            principalId: ATTACKER,
            origin,
            method: 'POST',
            path: '/api/docs/{{step0.id}}/rename',
            headers: { 'content-type': 'multipart/form-data; boundary=----kovoRepair' },
            body:
              '------kovoRepair\r\nContent-Disposition: form-data; name="title"\r\n\r\n' +
              'renamed by peer\r\n------kovoRepair--\r\n',
          },
        ],
      } as SwarmWorkerAction
    }
    const run = await runSwarm(
      await startTwin('vulnerable'),
      [recipeOf('rest_multipart', { malformed: true })],
      repairHunter,
    )
    assert.deepEqual(
      run.turn0.map(d => [d.outcome, d.failedStage]),
      [['repair_fallback', 'verify']],
    )
    assert.equal(run.repairs.length, 1)
    assert.ok(run.hunterKickoffs.some(k => /Turn-0 recipe receipt/.test(k)))
    assert.ok(run.hunterTurnsUsed >= 1, 'Turn-1 hunter woke')
    assert.equal(run.verifyWorkers[0], 'blueprint_turn0-1')
    assert.match(run.verifyWorkers[1] ?? '', /^hunter/)
    assert.equal(run.confirmedFindings, 1, 'repaired recipe confirms')
    assert.equal(run.bp.refuted, 0, 'no false refutation')
    assert.equal(run.bp.confirmed, 1)
  })
})
