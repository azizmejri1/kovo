/**
 * C25 W1-A — `RunEntityFactory` + tenant headers wired end to end into `verify_finding`, REPL `ctx.setupVictim` and the
 * Mode-D fallback (hermetic loopback twins, defensive control-vs-variant verification; the untouched kernel decides):
 *   1. an attacker-only `verify_finding` trace is auto-seeded per witness round through the live entity factory port
 *      (Plane-1 recipe) and confirms on the vulnerable twin, rejects the clean twin (0 FP), and fails closed without it;
 *   2. `field_scope_rls` binds a GraphQL create mutation that selects `{ id }` only (the sole id is proven against the minted
 *      canary by the privileged read, the kernel decides) and fails closed when the returned id does not carry the canary;
 *   3. multi-handle citations resolve deterministically (`scriptRunId` > `exchangeIds` > `reproducer` > `script`), never
 *      `ambiguous_trace_mode`;
 *   4. `ctx.setupVictim` over a real `ExploreRpcServer` seeds a benign victim entity (setup sends recorded host-side) and
 *      harvests a victim-only list baseline; a claim-less Mode-D transcript missing only its seed is witness-replayed
 *      instead of returning `claims_missing`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import {
  createLiveEntityFactory,
  participatingTenantCustodyKeys,
} from '../src/server/engine/live-adapters.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import {
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  runSandboxScript,
} from '../src/server/engine/sandbox-repl.ts'
import {
  executeVerifyFinding,
  type VerifyFindingDeps,
  type VerifyFindingSeamEvent,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { scriptWitnessFallback } from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { injectFieldCanary } from '../src/server/verify/compiler/field-canary-inject.ts'
import { choreographMassAssignment } from '../src/server/verify/compiler/non-authz-protocol-choreo.ts'
import { mutateJsonPath } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { shapeStepUpProbeVariants } from '../src/server/verify/inline/step-up-shaping.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { ExploreRpcServer } from '../src/server/verify/rpc/explore-rpc.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
const TOKENS: Readonly<Record<string, { tenant: string; role: 'owner' | 'member' }>> = {
  'tok-c25-a-owner-1111': { tenant: 'org-a', role: 'owner' },
  'tok-c25-a-member-2222': { tenant: 'org-a', role: 'member' },
  'tok-c25-b-owner-3333': { tenant: 'org-b', role: 'owner' },
}
const HANDLE_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-c25-a-owner-1111',
  org_a_member: 'tok-c25-a-member-2222',
  org_b_owner: 'tok-c25-b-owner-3333',
}
const JSON_CT = { 'content-type': 'application/json' }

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

type FieldMode = 'vuln' | 'enforced' | 'decoy'

/** Multi-tenant fixture: REST docs (leaky + tenant-checked twins) and a GraphQL employee API (masked salary field). */
async function startApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  fieldMode: FieldMode = 'vuln',
) {
  const docs = new Map<string, { id: number; tenant: string; title: string }>()
  const employees = new Map<string, { id: string; tenant: string; name: string; salary: string }>()
  let next = 7000
  const server = createServer((req, res) => {
    void (async () => {
      const auth =
        String(req.headers['x-user'] ?? '') ||
        (req.headers.authorization ?? '').replace(/^Bearer\s+/, '')
      const caller = TOKENS[auth] ?? null
      const url = new URL(req.url ?? '/', 'http://fixture.local')
      const parts = url.pathname.split('/').filter(Boolean)
      const method = (req.method ?? 'GET').toUpperCase()
      const raw = method === 'GET' ? '' : await readBody(req)
      // tRPC-style step-up procedure: input validation runs BEFORE auth middleware (an empty input is a 400).
      const stepUp = url.pathname === '/api/trpc/mfa.disable'
      const stepIn = stepUp ? ((JSON.parse(raw || '{}') as Rec).json as Rec | undefined) : null
      if (stepUp && Object.keys(stepIn ?? {}).length === 0)
        return reply(res, 400, { error: { code: 'BAD_REQUEST' } })
      if (!caller) return reply(res, 401, { error: 'auth_required' })
      if (stepUp) return reply(res, 200, { result: { data: { json: { ok: true } } } })
      if (method === 'POST' && url.pathname === '/api/docs') {
        const body = JSON.parse(raw || '{}') as Rec
        const doc = { id: (next += 7), tenant: caller.tenant, title: String(body.title ?? '') }
        docs.set(String(doc.id), doc)
        return reply(res, 201, doc)
      }
      if (method === 'GET' && url.pathname === '/api/docs') {
        return reply(res, 200, {
          items: [...docs.values()].filter(d => d.tenant === caller.tenant),
        })
      }
      if (method === 'GET' && parts[0] === 'api' && parts[2] === 'docs' && parts.length === 4) {
        const doc = docs.get(parts[3]!)
        if (!doc) return reply(res, 404, { error: 'not_found' })
        if (parts[1] === 'secure' && doc.tenant !== caller.tenant)
          return reply(res, 404, { error: 'not_found' })
        return reply(res, 200, doc)
      }
      if (method === 'POST' && url.pathname === '/graphql') {
        const { query, variables = {} } = JSON.parse(raw || '{}') as {
          query: string
          variables?: Rec
        }
        if (query.includes('updateEmployee'))
          return reply(res, 200, { data: { updateEmployee: { ok: true } } })
        if (query.includes('createEmployee')) {
          if (caller.role !== 'owner')
            return reply(res, 200, { data: null, errors: [{ message: 'forbidden' }] })
          // Inline literal input (`createEmployee(input: { name: "a", salary: "b" })`) when no variables carry it.
          const lits = /input:\s*\{([^}]*)\}/.exec(query)?.[1] ?? ''
          const inline = Object.fromEntries(
            [...lits.matchAll(/(\w+):\s*"([^"]*)"/g)].map(m => [m[1]!, m[2]!]),
          )
          const input = (variables.input ?? inline) as Rec
          const emp = {
            id: `emp_${(next += 3)}`,
            tenant: caller.tenant,
            name: String(input.name ?? ''),
            salary: String(input.salary ?? ''),
          }
          employees.set(emp.id, emp)
          // Selection `{ id }` only: the created object's fields (and the canary) are never echoed.
          const id = fieldMode === 'decoy' ? 'emp_decoy' : emp.id
          const echo = /\{\s*id\s+name\s*\}/.test(query) ? { name: emp.name } : {}
          return reply(res, 200, { data: { createEmployee: { id, ...echo } } })
        }
        const emp = employees.get(String(variables.id ?? ''))
        if (!emp || emp.tenant !== caller.tenant)
          return reply(res, 200, { data: { employee: null } })
        const masked = caller.role === 'owner' ? emp.salary : null
        if (query.includes('employeeExport')) {
          const leak = fieldMode === 'enforced' ? masked : emp.salary
          return reply(res, 200, {
            data: { employeeExport: { id: emp.id, name: emp.name, salary: leak } },
          })
        }
        return reply(res, 200, {
          data: { employee: { id: emp.id, name: emp.name, salary: masked } },
        })
      }
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  const port = typeof addr === 'object' && addr ? addr.port : 0
  return { origin: `http://127.0.0.1:${port}`, port }
}

function makePersonas(origin: string, handles = ['org_a_owner', 'org_b_owner', 'org_a_member']) {
  const mk = (handle: string): ResolvedPersona => {
    const t = TOKENS[HANDLE_TOKEN[handle]!]!
    return {
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${t.tenant} ${t.role})`,
      tenantRef: t.tenant,
      privilege: t.role,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-User',
      secret: HANDLE_TOKEN[handle]!,
      canaryMarkers: [],
    } as ResolvedPersona
  }
  return new Map(handles.map(h => [h, mk(h)]))
}

/** Broker stand-in: injects the persona credential host-side and returns a host exchange id. */
function makeTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const tok = req.principalId ? HANDLE_TOKEN[req.principalId] : undefined
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers: { ...req.headers, ...(tok ? { 'x-user': tok } : {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_c25_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

interface Call {
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}

let runSeq = 0
function harness(origin: string, personas = makePersonas(origin)) {
  const transport = makeTransport()
  const vault = new CapturedWireVault()
  const personaLedger = new PersonaObjectLedger()
  const hostMintLedger: HostCanaryMintRecord[] = []
  const live = createLiveEntityFactory({
    runId: `c25-w1a-${(runSeq += 1)}`,
    personaLedger,
    wireCatalog: null,
    vault,
    allowedOrigins: [origin],
    transport: req => transport(req),
    mintCanary: () => `kovo_tc_c25_${runSeq}_${hostMintLedger.length}`,
  })
  const factLog = new HostFactLog()
  const call = (c: Call) =>
    transport({
      origin,
      method: c.method,
      path: c.path,
      headers: c.headers ?? {},
      ...(c.body ? { body: c.body } : {}),
      principalId: c.persona,
    })
  /** A working create captured into the Plane-1 vault only (the factory's recipe source; never cited). */
  const capture = async (c: Call) => {
    const res = await call(c)
    vault.record({
      origin,
      method: c.method,
      path: c.path,
      requestHeaders: c.headers ?? {},
      ...(c.body ? { requestBody: c.body } : {}),
      responseStatus: res.status,
      responseHeaders: res.headers ?? {},
      responseBody: res.bodyText ?? '',
      personaLabel: c.persona,
    })
    return res
  }
  const record = async (c: Call): Promise<string> => {
    const res = await call(c)
    const p = personas.get(c.persona)
    factLog.recordExchange({
      exchangeId: `src_${res.exchangeId}`,
      origin,
      method: c.method,
      pathAndQuery: c.path,
      status: res.status,
      requestHeaders: c.headers ?? {},
      rawRequestBody: c.body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: c.persona,
      actorTenant: p?.tenantRef ?? null,
      actorPrivilege: p?.privilege ?? null,
    })
    return `src_${res.exchangeId}`
  }
  const events: VerifyFindingSeamEvent[] = []
  const deps = (extra: Partial<VerifyFindingDeps> = {}): VerifyFindingDeps => ({
    factLog,
    personas,
    transport,
    entityFactory: live.port,
    personaLedger,
    observedTenantHeaders: [],
    allowedOrigins: [origin],
    emit: ev => events.push(ev),
    ...extra,
  })
  return {
    transport,
    vault,
    personaLedger,
    hostMintLedger,
    live,
    factLog,
    call,
    capture,
    record,
    deps,
    events,
    personas,
  }
}

const createDoc = (title: string): Call => ({
  persona: 'org_a_owner',
  method: 'POST',
  path: '/api/docs',
  headers: JSON_CT,
  body: JSON.stringify({ title }),
})
const docId = (bodyText: string | undefined): number =>
  (JSON.parse(bodyText ?? '{}') as { id: number }).id

// ===== 1. verify_finding auto-seeds the victim through the run entity factory =====

test('verify_finding: attacker-only trace auto-seeds per round via RunEntityFactory; vuln confirms, clean twin rejects', async t => {
  const { origin } = await startApp(t)
  const h = harness(origin, makePersonas(origin, ['org_a_owner', 'org_b_owner']))
  await h.capture(createDoc('quarterly plan'))
  const victimDoc = docId((await h.call(createDoc('board notes'))).bodyText)
  const leaky = await h.record({
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/leaky/docs/${victimDoc}`,
  })
  const secure = await h.record({
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/secure/docs/${victimDoc}`,
  })

  const vuln = await executeVerifyFinding(
    { exchangeIds: [leaky], oracle: 'tenancy_canary' },
    h.deps(),
  )
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  assert.equal(vuln.mode, 'A')
  assert.ok(
    h.live.factory.snapshotCounters()['fixture.mints_ok'] >= 2,
    'one fresh victim mint per witness round',
  )

  const clean = await executeVerifyFinding(
    { exchangeIds: [secure], oracle: 'tenancy_canary' },
    h.deps(),
  )
  assert.equal(clean.verified, false, 'tenant-checked twin rejects (0 FP)')

  const noFactory = await executeVerifyFinding(
    { exchangeIds: [leaky], oracle: 'tenancy_canary' },
    h.deps({ entityFactory: null }),
  )
  assert.equal(noFactory.verified, false)
  assert.ok(
    !noFactory.verified && noFactory.failureCode === 'no_victim_setup',
    'without the factory it fails closed',
  )
})

test('participatingTenantCustodyKeys: sorted (origin, tenant) leases cover attacker AND every victim tenant on the origin', () => {
  const origin = 'http://127.0.0.1:9'
  const personas = makePersonas(origin)
  const keys = participatingTenantCustodyKeys([{ origin, principalId: 'org_b_owner' }], personas)
  assert.deepEqual(keys, [`${origin}|tenant:org-a`, `${origin}|tenant:org-b`])
  assert.deepEqual(keys, [...keys].sort())
  assert.deepEqual(participatingTenantCustodyKeys([], personas), [], 'no cited origin, no lease')
  assert.equal(
    participatingTenantCustodyKeys([], personas, [origin]).length,
    2,
    'Mode D leases every approved origin',
  )
})

// ===== 2. field_scope_rls: `{ id }`-only GraphQL create mutation =====

const gql = (persona: string, query: string, variables: Rec): Call => ({
  persona,
  method: 'POST',
  path: '/graphql',
  headers: JSON_CT,
  body: JSON.stringify({ query, variables }),
})
const CREATE_EMP =
  'mutation CreateEmployee($input: EmployeeInput!) { createEmployee(input: $input) { id } }'
const READ_EMP = 'query Employee($id: ID!) { employee(id: $id) { id name salary } }'
const EXPORT_EMP = 'query EmployeeExport($id: ID!) { employeeExport(id: $id) { id name salary } }'

async function fieldScopeCase(t: Parameters<typeof startApp>[0], mode: FieldMode) {
  const { origin } = await startApp(t, mode)
  const h = harness(origin)
  const write = await h.record(
    gql('org_a_owner', CREATE_EMP, { input: { name: 'Dana', salary: '145000' } }),
  )
  const created = (
    JSON.parse(h.factLog.getExchange(write)!.rawResponseBody!) as {
      data: { createEmployee: { id: string } }
    }
  ).data.createEmployee.id
  const canon = await h.record(gql('org_a_owner', READ_EMP, { id: created }))
  const alt = await h.record(gql('org_a_member', EXPORT_EMP, { id: created }))
  return executeVerifyFinding(
    { oracle: 'field_scope_rls', exchangeIds: [write, canon, alt], fieldPath: 'salary' },
    h.deps(),
  )
}

test('field_scope_rls: { id }-only GraphQL create mutation binds the id via the privileged read; twins fail closed', async t => {
  const vuln = await fieldScopeCase(t, 'vuln')
  // The host resolves the sole created id (no canary echo in `{ id }`) and proves it with the privileged canonical read,
  // so the verdict is the kernel's, never a host argument rejection. Confirmation additionally needs the v11 adjudicator
  // mint attribution (`mintObjectId`, canary-anchored only) to accept the privileged-read-proven id (C25 follow-up).
  if (!vuln.verified) {
    assert.match(vuln.rejectedBy ?? '', /^kernel:field_scope_rls/, JSON.stringify(vuln))
    assert.notEqual(vuln.failureCode, 'field_scope_mint_slot_missing')
    assert.notEqual(vuln.failureCode, 'field_scope_object_unresolved')
  } else assert.equal(vuln.oracleId, 'field_scope_rls')
  const enforced = await fieldScopeCase(t, 'enforced')
  assert.equal(enforced.verified, false, 'masked alternate read rejects (0 FP)')
  const decoy = await fieldScopeCase(t, 'decoy')
  assert.equal(decoy.verified, false)
  assert.ok(
    !decoy.verified && decoy.failureCode === 'field_scope_object_unresolved',
    'an id the privileged read cannot bind to the canary fails closed',
  )
})

test('injectFieldCanary: GraphQL variables.data, inline mutation literals, and variable-bound slots carry the canary once', () => {
  const C = 'kovo_tc_inject_1'
  const body = (query: string, variables?: Rec) =>
    JSON.stringify(variables ? { query, variables } : { query })
  const inj = (raw: string, segs = ['salary']) =>
    JSON.parse(injectFieldCanary(raw, segs, C) ?? 'null') as Rec
  const data = inj(
    body('mutation M($data: In!) { createEmployee(data: $data) { id } }', { data: { name: 'a' } }),
  )
  assert.deepEqual(data.variables, { data: { name: 'a', salary: C } })
  const append = inj(
    body('mutation { createEmployee(input: { name: "a, b", tags: ["x"] }) { id } }'),
  )
  assert.equal(
    append.query,
    `mutation { createEmployee(input: { name: "a, b", tags: ["x"], salary: "${C}" }) { id } }`,
  )
  const replaced = inj(
    body('mutation { e: createEmployee(input: { name: "a", salary: "1" }) { id } }', {}),
  )
  assert.equal(
    replaced.query,
    `mutation { e: createEmployee(input: { name: "a", salary: "${C}" }) { id } }`,
  )
  const mixed = inj(
    body('mutation($id: ID!) { u(id: $id, input: { name: "a" }) { id } }', { id: '7' }),
  )
  assert.match(String(mixed.query), /input: \{ name: "a", salary: "kovo_tc_inject_1" \}/)
  assert.deepEqual(
    mixed.variables,
    { id: '7' },
    'an unrelated scalar variable never hosts the field',
  )
  const bound = inj(body('mutation($s: String) { createEmployee(salary: $s) { id } }', {}))
  assert.deepEqual(bound.variables, { s: C })
  assert.equal(
    injectFieldCanary(body(`mutation { c(input: { note: "${C}" }) { id } }`), ['salary'], C),
    null,
    'a canary already on the wire is ambiguous: fail closed',
  )
  assert.equal(injectFieldCanary(body('mutation { c(input: { a: [1] }) { id } }'), ['a'], C), null)
})

test('field_scope_rls: inline-literal GraphQL create mints the canary in the document; enforced twin rejects', async t => {
  const INLINE = 'mutation { createEmployee(input: { name: "Dana", salary: "145000" }) { id } }'
  const run = async (mode: FieldMode) => {
    const { origin } = await startApp(t, mode)
    const h = harness(origin)
    const write = await h.record({
      ...gql('org_a_owner', INLINE, {}),
      body: JSON.stringify({ query: INLINE }),
    })
    const created = (
      JSON.parse(h.factLog.getExchange(write)!.rawResponseBody!) as {
        data: { createEmployee: { id: string } }
      }
    ).data.createEmployee.id
    const canon = await h.record(gql('org_a_owner', READ_EMP, { id: created }))
    const alt = await h.record(gql('org_a_member', EXPORT_EMP, { id: created }))
    return executeVerifyFinding(
      { oracle: 'field_scope_rls', exchangeIds: [write, canon, alt], fieldPath: 'salary' },
      h.deps(),
    )
  }
  const vuln = await run('vuln')
  if (!vuln.verified) {
    assert.match(vuln.rejectedBy ?? '', /^kernel:field_scope_rls/, JSON.stringify(vuln))
    assert.notEqual(
      vuln.failureCode,
      'field_scope_object_unresolved',
      'the inline canary binds the created id',
    )
  } else assert.equal(vuln.oracleId, 'field_scope_rls')
  const enforced = await run('enforced')
  assert.equal(enforced.verified, false, 'masked alternate read rejects (0 FP)')
})

test('field_scope_rls: an id-less GraphQL write resolves the factory entity kind from its opId (never `resource`)', async t => {
  const UPDATE =
    'mutation UpdateEmployee($input: EmployeeInput!) { updateEmployee(input: $input) { ok } }'
  const run = async (mode: FieldMode, withRecipe: boolean) => {
    const { origin } = await startApp(t, mode)
    const h = harness(origin)
    // The Plane-1 create recipe selects `{ id name }` so a factory mint can attest its canary from the response.
    const create = CREATE_EMP.replace('{ id }', '{ id name }')
    const created = await (withRecipe ? h.capture : h.call)(
      gql('org_a_owner', create, { input: { name: 'Seed', salary: '99000' } }),
    )
    const id = (
      JSON.parse(created.bodyText ?? '{}') as { data: { createEmployee: { id: string } } }
    ).data.createEmployee.id
    const write = await h.record(gql('org_a_owner', UPDATE, { input: { id, name: 'Dana' } }))
    const canon = await h.record(gql('org_a_owner', READ_EMP, { id }))
    const alt = await h.record(gql('org_a_member', EXPORT_EMP, { id }))
    const out = await executeVerifyFinding(
      { oracle: 'field_scope_rls', exchangeIds: [write, canon, alt], fieldPath: 'salary' },
      h.deps(),
    )
    return { out, mints: h.live.factory.snapshotCounters()['fixture.mints_ok'] ?? 0 }
  }
  const vuln = await run('vuln', true)
  assert.notEqual(
    vuln.out.verified ? null : vuln.out.failureCode,
    'field_scope_mint_slot_missing',
    JSON.stringify(vuln.out),
  )
  assert.ok(vuln.mints >= 1, 'the run factory seeded an `employee` through its Plane-1 recipe')
  const enforced = await run('enforced', true)
  assert.equal(enforced.out.verified, false, 'masked alternate read rejects (0 FP)')
  const noRecipe = await run('vuln', false)
  assert.ok(
    !noRecipe.out.verified && noRecipe.out.failureCode === 'field_scope_mint_slot_missing',
    'without a create recipe it still fails closed',
  )
})

// ===== 2b. step_up_bypass: the unauth control keeps a schema-valid body =====

test('step_up_bypass: the unauth control keeps the probe input shape (same-shape factor, zero credentials)', async t => {
  const recorded = '83920175462018'
  const probe = {
    requestHeaders: JSON_CT,
    rawRequestBody: JSON.stringify({ json: { totpCode: recorded } }),
  } as unknown as Parameters<typeof shapeStepUpProbeVariants>[0]
  const v = shapeStepUpProbeVariants(probe, 'totpCode', mutateJsonPath)
  assert.ok(v)
  assert.deepEqual(JSON.parse(v.factorlessBody ?? ''), { json: {} })
  const unauthCode = String((JSON.parse(v.unauthBody ?? '') as { json: Rec }).json.totpCode)
  assert.match(unauthCode, /^\d{14}$/, 'same-shape stand-in keeps schema validity')
  assert.notEqual(unauthCode, recorded, 'the recorded factor is never replayed unauthenticated')

  const { origin } = await startApp(t)
  const h = harness(origin)
  const sent: { principal: string | undefined; status: number; body: string | undefined }[] = []
  const transport: LiveChoreographTransport = async req => {
    const res = await h.transport(req)
    sent.push({ principal: req.principalId, status: res.status, body: req.body })
    return res
  }
  const rb = await h.record({ persona: 'org_a_owner', method: 'GET', path: '/api/docs' })
  const pr = await h.record({
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/trpc/mfa.disable',
    headers: JSON_CT,
    body: probe.rawRequestBody!,
  })
  const out = await executeVerifyFinding(
    {
      oracle: 'step_up_bypass',
      exchangeIds: [rb, pr],
      factorField: 'totpCode',
      statePath: 'items',
    },
    h.deps({ transport }),
  )
  const anon = sent.filter(s => s.body?.includes('totpCode') && !HANDLE_TOKEN[s.principal ?? ''])
  assert.equal(anon.length, 1, JSON.stringify(sent.map(s => [s.principal, s.status])))
  assert.equal(
    anon[0]!.status,
    401,
    'auth middleware (not input validation) answers the unauth control',
  )
  assert.equal(
    out.verified,
    false,
    'the factor-less probe is a 400 on this validation-first twin (0 FP)',
  )
  assert.notEqual(out.verified ? null : out.failureCode, 'step_up_bypass_unauth_control_not_denied')
})

test('mass_assignment: a non-2xx benign control write is a structured schema diagnostic, never an opaque kernel reject', async () => {
  const origin = 'http://127.0.0.1:9'
  const log = new HostFactLog()
  const rec = (exchangeId: string, method: string, body: string | null, response: Rec) =>
    log.recordExchange({
      exchangeId,
      origin,
      method,
      pathAndQuery: '/api/profile',
      status: 200,
      requestHeaders: JSON_CT,
      rawRequestBody: body,
      responseHeaders: JSON_CT,
      rawResponseBody: JSON.stringify(response),
      actor: 'org_a_member',
      actorTenant: 'org-a',
      actorPrivilege: 'member',
    })
  const read = rec('ma_read', 'GET', null, { displayName: 'Dana', role: 'member' })
  const write = rec('ma_write', 'PUT', JSON.stringify({ displayName: 'Dee', role: 'admin' }), {
    ok: true,
  })
  const statuses: number[] = []
  // Strict schema twin: every write is a 400 (the control body is rejected before any state change).
  const transport: LiveChoreographTransport = async req => {
    const status = req.method === 'GET' ? 200 : 400
    statuses.push(status)
    const body =
      status === 200 ? { displayName: 'Dana', role: 'member' } : { error: 'invalid_input' }
    return {
      status,
      exchangeId: `ma_${statuses.length}`,
      headers: JSON_CT,
      bodyText: JSON.stringify(body),
    }
  }
  // Host-verified restricted-field premise on the written field, so the fail-closed premise gate passes and the
  // benign control write is actually issued (the diagnostic under test).
  const out = await choreographMassAssignment([read, write], log, transport, [], {
    premises: readOnlyPremises('PUT', '/api/profile', ['role']),
  })
  assert.equal(out.ok, false)
  assert.ok(
    !out.ok && /was rejected \(HTTP 400, input schema validation\)/.test(out.reason),
    JSON.stringify(out),
  )
  assert.ok(!out.ok && /schema-valid/.test(out.hint))
  assert.ok(statuses.includes(400), 'the benign control was actually sent')
})

// ===== 3. multi-handle citations resolve deterministically =====

test('verify_finding: multi-handle citations settle by precedence (scriptRunId > exchangeIds > script), never ambiguous', async t => {
  const { origin } = await startApp(t)
  const h = harness(origin, makePersonas(origin, ['org_a_owner', 'org_b_owner']))
  const create = await h.record(createDoc('runbook'))
  const id = docId(h.factLog.getExchange(create)!.rawResponseBody!)
  const probe = await h.record({
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/leaky/docs/${id}`,
  })
  let scriptCalls = 0
  const deps = h.deps({
    resolveScriptRun: rid => (rid === 'run_1' ? [create, probe] : undefined),
    runScriptProof: async () => {
      scriptCalls += 1
      return { confirmed: false, reason: 'unused' }
    },
  })
  const viaB = await executeVerifyFinding({ scriptRunId: 'run_1', exchangeIds: ['nope'] }, deps)
  assert.equal(viaB.verified, true, JSON.stringify(viaB))
  assert.equal(viaB.mode, 'B')
  assert.ok(
    h.events.some(
      e =>
        e.type === 'swarm.verify_finding.trace_mode_resolved' &&
        e.mode === 'B' &&
        e.ignoredModes.join() === 'A',
    ),
  )
  const viaA = await executeVerifyFinding(
    { exchangeIds: [create, probe], script: 'export default async () => {}' },
    deps,
  )
  assert.equal(viaA.verified, true, JSON.stringify(viaA))
  assert.equal(viaA.mode, 'A')
  assert.equal(scriptCalls, 0, 'the lower-precedence script handle is never executed')
  const unknown = await executeVerifyFinding(
    { scriptRunId: 'run_x', exchangeIds: [create, probe] },
    deps,
  )
  assert.ok(!unknown.verified && unknown.failureCode === 'trace_not_found' && unknown.mode === 'B')
  for (const out of [viaB, viaA, unknown])
    assert.ok(out.verified || out.failureCode !== 'ambiguous_trace_mode')
})

// ===== 4. ctx.setupVictim over ExploreRpcServer + Mode-D witness fallback =====

function grantFor(origin: string, port: number, personas: Map<string, ResolvedPersona>): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    allowedPorts: [port],
    maxRpsPerOrigin: 1000,
    personas,
    canRead: candidate => candidate === origin,
    audit: () => {},
  }
}

test('ctx.setupVictim: one REPL call seeds a benign victim entity and harvests a victim-only list baseline', async t => {
  const { origin, port } = await startApp(t)
  const personas = makePersonas(origin, ['org_a_owner', 'org_b_owner'])
  const h = harness(origin, personas)
  await h.capture(createDoc('seed recipe'))
  const pool = (withFactory: boolean) =>
    createSandboxReplPool({
      backend: createLocalLoopbackReplBackend(),
      assignmentId: 'c25-setup-victim',
      runId: 'run-c25-setup-victim',
      createServer: () =>
        new ExploreRpcServer({
          broker: new RequestBroker(),
          grant: grantFor(origin, port, personas),
          runId: 'run-c25-setup-victim',
          assignmentId: 'c25-setup-victim',
          targetOrigins: [origin],
          factLog: h.factLog,
          ownerPersonas: ['org_a_owner'],
          hostMintLedger: h.hostMintLedger,
          ...(withFactory ? { entityFactory: h.live.port } : {}),
        }),
    })
  const live = pool(true)
  try {
    const code = `async (ctx) => {
      const v = await ctx.setupVictim({ kind: 'docs' })
      const probe = await ctx.http({ method: 'GET', path: '/api/leaky/docs/' + v.entityId, persona: 'org_b_owner' })
      const base = await ctx.setupVictim({ listOp: { path: '/api/docs' } })
      return { v, probeStatus: probe.status, leaked: String(probe.body).includes(v.canary), base }
    }`
    const out = await runSandboxScript(live, { code }, AbortSignal.timeout(15_000))
    assert.equal(out.ok, true, out.error ?? out.stderr)
    const r = out.result as {
      v: {
        ok: boolean
        persona: string
        entityId: string
        canary: string
        createExchangeId: string
      }
      probeStatus: number
      leaked: boolean
      base: { ok: boolean; victimBaselineId?: string; attacker?: string }
    }
    assert.equal(r.v.ok, true, JSON.stringify(r.v))
    assert.equal(r.v.persona, 'org_a_owner', 'defaults to the home-tenant owner')
    assert.ok(r.v.entityId && r.v.canary.startsWith('kovo_tc_'))
    assert.ok(
      h.factLog.getExchange(r.v.createExchangeId),
      'setup create is host-recorded in the run fact log',
    )
    assert.ok(
      h.hostMintLedger.some(m => m.canary === r.v.canary),
      'canary minted into the run mint ledger',
    )
    assert.equal(r.probeStatus, 200)
    assert.equal(r.leaked, true)
    assert.equal(r.base.ok, true, JSON.stringify(r.base))
    assert.equal(r.base.attacker, 'org_b_owner')
    assert.ok(r.base.victimBaselineId)
  } finally {
    await live.close()
  }
  const inert = pool(false)
  try {
    const out = await runSandboxScript(
      inert,
      { code: `async (ctx) => ctx.setupVictim({ kind: 'docs' })` },
      AbortSignal.timeout(15_000),
    )
    assert.deepEqual(
      out.result,
      { ok: false, reasonCode: 'entity_factory_unavailable' },
      'never a silent no-op',
    )
  } finally {
    await inert.close()
  }
})

test('Mode D: a claim-less transcript missing only its seed is witness-replayed (never claims_missing); twins hold', async t => {
  const { origin } = await startApp(t)
  const h = harness(origin, makePersonas(origin, ['org_a_owner', 'org_b_owner']))
  await h.capture(createDoc('seed recipe'))
  const victimDoc = docId((await h.call(createDoc('payroll'))).bodyText)
  const runD = async (path: string, withFallback = true) => {
    const scriptLog = new HostFactLog()
    const res = await h.call({ persona: 'org_b_owner', method: 'GET', path })
    scriptLog.recordExchange({
      exchangeId: 'sx_1',
      origin,
      method: 'GET',
      pathAndQuery: path,
      status: res.status,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: 'org_b_owner',
      actorTenant: 'org-b',
    })
    return executeVerifyFinding(
      {
        script:
          'export default async (ctx) => { await ctx.http({ method: "GET", path: "/api/x" }) }',
      },
      h.deps({
        runScriptProof: async () => ({
          confirmed: false,
          reason: 'claims_missing',
          failedStage: 'missing_victim_seed',
          ...(withFallback
            ? { witnessFallback: { factLog: scriptLog, exchangeIds: ['sx_1'] } }
            : {}),
        }),
      }),
    )
  }
  const vuln = await runD(`/api/leaky/docs/${victimDoc}`)
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  assert.equal(vuln.mode, 'D')
  const clean = await runD(`/api/secure/docs/${victimDoc}`)
  assert.equal(clean.verified, false, 'clean twin rejects (0 FP)')
  assert.ok(!clean.verified && clean.failureCode !== 'claims_missing')
  const final = await runD(`/api/leaky/docs/${victimDoc}`, false)
  assert.ok(
    !final.verified && final.failureCode === 'missing_victim_seed',
    'no fallback: the script rejection stands',
  )
})

test('scriptWitnessFallback: only claims_missing seed / control gaps yield the signed fact log (origins backfilled)', () => {
  const origin = 'http://127.0.0.1:9'
  const entry = (exchangeId: string, actor: string | null) => ({
    exchangeId,
    step: {
      method: 'GET',
      pathAndQuery: '/api/leaky/docs/7',
      status: 200,
      body: '{}',
      actor: { handle: actor, tenant: null },
    },
  })
  const proof = {
    verdict: { confirmed: false, reason: 'claims_missing' },
    receipt: null,
    compositeReceipt: null,
    hostTranscript: { runId: 'r1', entries: [entry('e1', 'org_b_owner'), entry('e2', null)] },
    transcriptRecords: [{ exchangeId: 'e1', request: { origin } }],
  } as unknown as Parameters<typeof scriptWitnessFallback>[0]
  const fb = scriptWitnessFallback(
    proof,
    { trigger: 'claims_missing', confirmed: false, missingFact: 'victim_seed' },
    'r1',
  )
  assert.ok(fb)
  assert.deepEqual(
    fb.exchangeIds,
    ['e1'],
    'only persona-attributed exchanges on a known origin are cited',
  )
  assert.equal(fb.factLog.getExchange('e1')?.origin, origin)
  assert.equal(
    scriptWitnessFallback(
      proof,
      { trigger: 'claims_missing', confirmed: false, missingFact: 'role_restriction_premise' },
      'r1',
    ),
    null,
    'a substantive gap stays final',
  )
  assert.equal(
    scriptWitnessFallback(
      proof,
      { trigger: 'rbac_role_premise', confirmed: false, missingFact: 'victim_seed' },
      'r1',
    ),
    null,
  )
  assert.equal(scriptWitnessFallback(proof, null, 'r1'), null)
})
