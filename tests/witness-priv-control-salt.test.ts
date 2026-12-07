/**
 * Lane P2: marker-parity privileged-control salting & bounded conflict retry (`trace-witness-priv-control.ts`).
 *
 * Pure unit proofs:
 *   1. up-front canary-leaf salt and conflict sibling salt keep `privControlParity === 'parity'` via kernel `markerSwapControl`;
 *   2. sibling salt keeps email/snake/slug/free-text grammar, puts canary once per probe leaf, caps at 3 (`siblingSlotsCapped`);
 *   3. URLs, id/mutation paths, persona emails, UUIDs, numerals, carried hop values, and swap-regex failures are excluded;
 *   4. REST salts the privileged control only (probe bindings stay empty).
 *
 * Hermetic loopback proofs (generic `/api/gql` app, vulnerable vs. enforced clean twin, 0 FP):
 *   5. leaky `createItem` (unique `name` + `slug`) confirms in <= 2 privileged sends/round; clean twin 0 FP;
 *   6. `deleteOneGroup` (already-consumed id) settles as `preflight_privileged_control_rejected` / `glue` / `needs_follow_up`;
 *   7. `assignRoleToMember` (already assigned) fails closed as `privileged_control_rejected` in 1 send;
 *   8. repeatable `editProviderConfig` preserves leaky confirmation and clean twin rejection;
 *   9. rejection details name the replaying persona + decoded outcome, and a camelCase unique-name conflict whose
 *      error names the key salts the identifier hyphen-free (`fooBarK<nonce>`) and confirms (clean twin 0 FP).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import {
  factLogExchangeResolver,
  settleVerifyFindingRejection,
} from '../src/server/engine/verify-reject-leads.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { markerSwapControl } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeTemplate, type VariantBinding } from '../src/server/protocol/request-compiler.ts'
import {
  nextHintFor,
  type VerifyTelemetryCounterEvent,
} from '../src/server/verify/compiler/trace-to-kernel.ts'
import { planPrivControlSalt } from '../src/server/verify/compiler/trace-witness-priv-control.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { compileWith } from '../src/server/verify/compiler/trace-witness-round-io.ts'
import { selectMutationCanaryBinding } from '../src/server/verify/compiler/trace-witness-slot-helpers.ts'
import { privControlParity } from '../src/server/verify/inline/rbac-priv-control-parity.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Ctx = { after: (fn: () => void | Promise<void>) => void }

const ORIGIN = 'https://app.example.test'
const GQL = '/api/gql'
const CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const NONCE = 'a1b2c3d4'
const RBAC = 'intra_tenant_rbac_bfla'
const EMPTY_CONFLICT = {
  carried: new Set<string>(),
  log: undefined,
  personaEmails: new Set<string>(),
}

function makeStep(method: string, path: string, body: unknown, seq = 2): TraceStep {
  const rawBody = JSON.stringify(body)
  const headers = { 'content-type': 'application/json' }
  const tpl = decodeTemplate({ origin: ORIGIN, method, path, headers, body: rawBody })
  const fact = new HostFactLog().recordExchange({
    exchangeId: `ex_${seq}`,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status: 200,
    requestHeaders: headers,
    rawRequestBody: rawBody,
    responseHeaders: headers,
    rawResponseBody: JSON.stringify({ data: { ok: true } }),
    actor: 'org_a_member',
  })
  return { fact, persona: 'org_a_member', tpl }
}

function assertKernelParity(
  step: TraceStep,
  ctrlBindings: readonly VariantBinding[],
  probeBindings: readonly VariantBinding[],
  checkMarkerSwap: boolean,
): void {
  const mk = (
    id: string,
    seq: number,
    persona: 'org_a_admin' | 'org_a_member',
    bindings: readonly VariantBinding[],
  ): OracleExchangeLike => {
    const compiled = compileWith(step.tpl, bindings)
    assert.ok(compiled.ok, 'frame compiled')
    return {
      exchangeId: id,
      seq,
      origin: compiled.request.origin,
      method: compiled.request.method,
      path: compiled.request.path,
      requestHeaders: compiled.request.headers,
      requestBody: compiled.request.body ?? null,
      status: 200,
      actorPersona: persona,
      actorTenant: 'org-a',
      actorRole: persona === 'org_a_admin' ? 'admin' : 'member',
    }
  }
  const ctrl = mk('ctrl', 1, 'org_a_admin', ctrlBindings)
  const probe = mk('probe', 2, 'org_a_member', probeBindings)
  assert.equal(privControlParity(ctrl, probe, CANARY), 'parity')
  if (checkMarkerSwap) {
    const g = buildOracleFactGraph([ctrl, probe]).exchangesById
    assert.equal(
      markerSwapControl(g.get(oracleFactId(ctrl))!, g.get(oracleFactId(probe))!, CANARY),
      true,
    )
  }
}

// -------------------------------------------------------------------------------------------------
// P2 pure unit tests
// -------------------------------------------------------------------------------------------------

test('up-front canary salt and conflict sibling salt preserve kernel markerSwapControl parity', () => {
  const step = makeStep('POST', GQL, {
    operationName: 'CreateItem',
    query: 'mutation CreateItem($input: ItemInput!) { createItem(input: $input) { id name slug } }',
    variables: {
      input: {
        name: 'Alpha Item',
        slug: 'alpha-item',
        code: 'alpha_code',
        contactEmail: 'alerts@acme.test',
        scope: 'workspace',
      },
    },
  })
  const mutation = selectMutationCanaryBinding({ terminal: step, seedSlots: new Map() }, [], CANARY)
  assert.deepEqual(
    mutation.map(b => b.slotPath),
    ['body.variables.input.name'],
  )

  const upfront = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: mutation,
    canary: CANARY,
    nonce: NONCE,
  })
  assert.deepEqual(upfront.controlBindings, [
    { slotPath: 'body.variables.input.name', value: `Alpha Item k${NONCE}` },
  ])
  assert.deepEqual(upfront.probeBindings, [])
  assert.equal(upfront.siblingSlotsCapped, false)
  assertKernelParity(step, upfront.controlBindings, mutation, true)

  const sibling = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: mutation,
    canary: CANARY,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Unique constraint failed on field slug' },
  })
  assert.equal(sibling.controlBindings.length, 3)
  assert.equal(sibling.probeBindings.length, 3)
  assertKernelParity(
    step,
    [...upfront.controlBindings, ...sibling.controlBindings],
    [...mutation, ...sibling.probeBindings],
    true,
  )
})

test('sibling salt keeps email/snake/slug/free-text grammar, inserts canary once per leaf, caps at 3', () => {
  const step = makeStep('POST', GQL, {
    query: 'mutation CreateItem($input: ItemInput!) { createItem(input: $input) { id } }',
    variables: {
      input: {
        name: 'Primary Item Title',
        contactEmail: 'ops@acme.test',
        code: 'item_alpha',
        slug: 'item-alpha',
        subtitle: 'Secondary Label',
      },
    },
  })
  const plan = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: [{ slotPath: 'body.variables.input.name', value: CANARY }],
    canary: CANARY,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate entry' },
  })
  assert.equal(plan.controlBindings.length, 3)
  assert.equal(plan.probeBindings.length, 3)
  assert.equal(plan.siblingSlotsCapped, true)

  const ctrl = new Map(plan.controlBindings.map(b => [b.slotPath, String(b.value)]))
  const prb = new Map(plan.probeBindings.map(b => [b.slotPath, String(b.value)]))
  assert.equal(ctrl.get('body.variables.input.contactEmail'), `ops_k${NONCE}@acme.test`)
  assert.equal(prb.get('body.variables.input.contactEmail'), `ops_${CANARY}@acme.test`)
  assert.equal(ctrl.get('body.variables.input.code'), `item_alpha_k${NONCE}`)
  assert.equal(prb.get('body.variables.input.code'), `item_alpha_${CANARY}`)
  assert.equal(ctrl.get('body.variables.input.slug'), `item-alpha-k${NONCE}`)
  assert.equal(prb.get('body.variables.input.slug'), `item-alpha-${CANARY}`)
  for (const b of plan.probeBindings) assert.equal(String(b.value).split(CANARY).length, 2)
  for (const b of plan.controlBindings) assert.ok(!String(b.value).includes(CANARY))

  const freeStep = makeStep('POST', GQL, {
    query: 'mutation CreateNote($input: NoteInput!) { createNote(input: $input) { id } }',
    variables: { input: { name: 'Main Note', subtitle: 'Team Summary' } },
  })
  const freePlan = planPrivControlSalt({
    step: freeStep,
    idBindings: [],
    mutationBindings: [{ slotPath: 'body.variables.input.name', value: CANARY }],
    canary: CANARY,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate subtitle' },
  })
  assert.deepEqual(freePlan.controlBindings, [
    { slotPath: 'body.variables.input.subtitle', value: `Team Summary k${NONCE}` },
  ])
  assert.deepEqual(freePlan.probeBindings, [
    { slotPath: 'body.variables.input.subtitle', value: `Team Summary ${CANARY}` },
  ])

  assert.deepEqual(
    planPrivControlSalt({
      step,
      idBindings: [],
      mutationBindings: [],
      canary: null,
      nonce: NONCE,
      conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate slug' },
    }),
    { controlBindings: [], probeBindings: [], siblingSlotsCapped: false },
  )
})

test('exclusions: URLs, id/mutation paths, persona emails, UUIDs, numerals, carried values, swap-regex failures', () => {
  const badStep = makeStep('POST', GQL, {
    query: 'mutation Up($input: UpInput!) { up(input: $input) { id } }',
    variables: {
      input: {
        webhookUrl: 'https://hooks.example.test/cb',
        slashText: 'alpha/beta',
        oversizeProse: 'word '.repeat(55).trim(),
      },
    },
  })
  for (const slot of ['webhookUrl', 'slashText', 'oversizeProse']) {
    const res = planPrivControlSalt({
      step: badStep,
      idBindings: [],
      mutationBindings: [{ slotPath: `body.variables.input.${slot}`, value: CANARY }],
      canary: CANARY,
      nonce: NONCE,
    })
    assert.deepEqual(res.controlBindings, [], `mode (a) skips ${slot}`)
  }

  const step = makeStep('POST', GQL, {
    query: 'mutation CreateItem($input: ItemInput!) { createItem(input: $input) { id } }',
    variables: {
      input: {
        name: 'Primary Name',
        reboundRef: 'ref-rebound',
        groupId: 'grp-explicit-id',
        webhookUrl: 'https://hooks.example.test/cb',
        ownerEmail: 'admin@org-a.test',
        externalRef: '550e8400-e29b-41d4-a716-446655440000',
        quantityText: '42',
        quantityNum: 99,
        badScalar: 'bad"} {x',
        carriedSlug: 'hop-carried-slug',
        freshSlug: 'eligible-slug',
      },
    },
  })
  const res = planPrivControlSalt({
    step,
    idBindings: [{ slotPath: 'body.variables.input.reboundRef', value: 'ref-new' }],
    mutationBindings: [{ slotPath: 'body.variables.input.name', value: CANARY }],
    canary: CANARY,
    nonce: NONCE,
    conflict: {
      errorBody: 'Unique conflict',
      carried: new Set(['hop-carried-slug']),
      log: undefined,
      personaEmails: new Set(['admin@org-a.test']),
    },
  })
  assert.deepEqual(res.controlBindings, [
    { slotPath: 'body.variables.input.freshSlug', value: `eligible-slug-k${NONCE}` },
  ])
  assert.deepEqual(res.probeBindings, [
    { slotPath: 'body.variables.input.freshSlug', value: `eligible-slug-${CANARY}` },
  ])
})

test('REST transport salts the privileged control only (probe bindings stay empty)', () => {
  const step = makeStep('POST', '/api/items', {
    name: 'Alpha Item',
    slug: 'alpha-item',
    code: 'alpha_code',
  })
  const mutation = [{ slotPath: 'body.name', value: CANARY }]
  const upfront = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: mutation,
    canary: CANARY,
    nonce: NONCE,
  })
  assert.deepEqual(upfront.controlBindings, [
    { slotPath: 'body.name', value: `Alpha Item k${NONCE}` },
  ])
  assert.deepEqual(upfront.probeBindings, [])

  const sibling = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: mutation,
    canary: CANARY,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate slug' },
  })
  assert.equal(sibling.controlBindings.length, 2)
  assert.deepEqual(sibling.probeBindings, [])
  assertKernelParity(
    step,
    [...upfront.controlBindings, ...sibling.controlBindings],
    mutation,
    false,
  )

  const restNoCanary = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: [],
    canary: null,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate slug' },
  })
  assert.ok(restNoCanary.controlBindings.length > 0)
  assert.deepEqual(restNoCanary.probeBindings, [])
})

// -------------------------------------------------------------------------------------------------
// P2 hermetic loopback harness (generic `/api/gql` workspace app; vulnerable vs. clean twin, 0 FP)
// -------------------------------------------------------------------------------------------------

const TOKENS: Readonly<Record<string, { tenant: string; role: string }>> = {
  'tok-a-admin': { tenant: 'org-a', role: 'admin' },
  'tok-a-member': { tenant: 'org-a', role: 'member' },
}
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_admin: 'tok-a-admin',
  org_a_member: 'tok-a-member',
}
const gqlErr = (code: string, message = code) => ({
  data: null,
  errors: [{ message, extensions: { code } }],
})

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

interface AppOpts {
  readonly enforce: boolean
  readonly uniqueSlug?: boolean
  readonly alwaysConflictCreate?: boolean
}

async function startGqlWorkspaceApp(t: Ctx, opts: AppOpts) {
  const state = { enforce: opts.enforce }
  const items: Array<{ id: string; tenant: string; name: string; slug: string }> = []
  const groups: Array<{ id: string; tenant: string; label: string }> = [
    { id: 'grp_pre_1', tenant: 'org-a', label: 'Existing Admin Group' },
    { id: 'grp_pre_2', tenant: 'org-a', label: 'Existing Target Group' },
  ]
  const assignments = new Set<string>()
  const providers: Array<{ id: string; tenant: string; type: string; name: string }> = []
  let seq = 3000

  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const actor = TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      if (route !== GQL || method !== 'POST') return reply(res, 404, { error: 'no_route' })
      if (!actor) return reply(res, 401, gqlErr('UNAUTHENTICATED'))
      const q = String(body.query ?? '')
      const vars = (body.variables ?? {}) as Rec
      const input = (vars.input ?? {}) as Rec
      const denied = state.enforce && actor.role === 'member'

      if (q.includes('createItem(')) {
        if (denied) return reply(res, 200, gqlErr('FORBIDDEN'))
        const name = String(input.name ?? '')
        const slug = String(input.slug ?? '')
        if (opts.alwaysConflictCreate && items.length >= 2)
          return reply(res, 200, gqlErr('CONFLICT', 'Duplicate slug'))
        const mine = items.filter(i => i.tenant === actor.tenant)
        if (mine.some(i => i.name === name))
          return reply(res, 200, gqlErr('CONFLICT', 'Duplicate name'))
        if (opts.uniqueSlug !== false && slug && mine.some(i => i.slug === slug))
          return reply(res, 200, gqlErr('CONFLICT', 'Duplicate slug'))
        const row = { id: `itm_${(seq += 7)}`, tenant: actor.tenant, name, slug }
        items.push(row)
        return reply(res, 200, {
          data: { createItem: { id: row.id, name: row.name, slug: row.slug } },
        })
      }
      if (q.includes('listItems')) {
        const listItems = items
          .filter(i => i.tenant === actor.tenant)
          .reverse()
          .map(({ id, name, slug }) => ({ id, name, slug }))
        return reply(res, 200, { data: { listItems } })
      }
      if (q.includes('deleteOneGroup(')) {
        if (denied) return reply(res, 200, gqlErr('FORBIDDEN'))
        const idx = groups.findIndex(g => g.id === vars.id && g.tenant === actor.tenant)
        if (idx < 0) return reply(res, 200, gqlErr('NOT_FOUND', 'Group not found'))
        return reply(res, 200, { data: { deleteOneGroup: { id: groups.splice(idx, 1)[0]!.id } } })
      }
      if (q.includes('listGroups')) {
        const listGroups = groups
          .filter(g => g.tenant === actor.tenant)
          .map(({ id, label }) => ({ id, label }))
        return reply(res, 200, { data: { listGroups } })
      }
      if (q.includes('assignRoleToMember(')) {
        if (denied) return reply(res, 200, gqlErr('FORBIDDEN'))
        const key = `${actor.tenant}:${String(vars.roleId ?? '')}:${String(vars.memberId ?? '')}`
        if (assignments.has(key))
          return reply(res, 200, gqlErr('CONFLICT', 'Role already assigned'))
        assignments.add(key)
        return reply(res, 200, { data: { assignRoleToMember: { assigned: true } } })
      }
      if (q.includes('createProviderConfig(')) {
        const p = {
          id: `prv_${(seq += 11)}`,
          tenant: actor.tenant,
          type: String(input.type ?? ''),
          name: '',
        }
        providers.push(p)
        return reply(res, 200, { data: { createProviderConfig: { id: p.id } } })
      }
      if (q.includes('editProviderConfig(')) {
        if (denied) return reply(res, 200, gqlErr('FORBIDDEN'))
        const p = providers.find(x => x.id === input.id && x.tenant === actor.tenant)
        if (!p) return reply(res, 200, gqlErr('NOT_FOUND'))
        p.name = String(input.name ?? p.name)
        return reply(res, 200, { data: { editProviderConfig: { id: p.id, name: p.name } } })
      }
      if (q.includes('listProviderConfigs')) {
        const listProviderConfigs = providers
          .filter(x => x.tenant === actor.tenant)
          .map(({ id, type, name }) => ({ id, type, name }))
        return reply(res, 200, { data: { listProviderConfigs } })
      }
      return reply(res, 200, gqlErr('UNKNOWN_OP'))
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return {
    origin: `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`,
    state,
  }
}

function wsPersonas(origin: string, ranked = true): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: string, email: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (org-a ${privilege})`,
      tenantRef: 'org-a',
      ...(ranked ? { privilege } : {}),
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      loginConfig: { adapter: 'json', email },
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as unknown as ResolvedPersona
  return new Map([
    ['org_a_admin', mk('org_a_admin', 'admin', 'admin@org-a.test')],
    ['org_a_member', mk('org_a_member', 'member', 'member@org-a.test')],
  ])
}

function wsTransport(
  onSend?: (principalId: string, body: string) => void,
): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    onSend?.(req.principalId ?? 'anon', req.body ?? '')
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
      exchangeId: `ws_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

interface Step {
  readonly persona: string
  readonly body: (prev: readonly Rec[]) => unknown
}
const gqlStep = (persona: string, query: string, vars?: (prev: readonly Rec[]) => Rec): Step => ({
  persona,
  body: prev => ({ query, ...(vars ? { variables: vars(prev) } : {}) }),
})

async function runWsVerify(
  t: Ctx,
  opts: AppOpts & {
    readonly opMatch?: string
    readonly flipAfterRecord?: boolean
    readonly citeIdx?: readonly number[]
    readonly unranked?: boolean
  },
  steps: readonly Step[],
  opName: string,
) {
  const app = await startGqlWorkspaceApp(t, opts)
  const log = new HostFactLog()
  const ids: string[] = []
  const prev: Rec[] = []
  const recTransport = wsTransport()
  for (const s of steps) {
    const body = JSON.stringify(s.body(prev))
    const headers = { 'content-type': 'application/json' }
    const res = await recTransport({
      origin: app.origin,
      method: 'POST',
      path: GQL,
      headers,
      body,
      principalId: s.persona,
    })
    const id = `sess_${ids.length}`
    log.recordExchange({
      exchangeId: id,
      origin: app.origin,
      method: 'POST',
      pathAndQuery: GQL,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(id)
    prev.push(JSON.parse(res.bodyText || '{}') as Rec)
  }
  if (opts.flipAfterRecord) app.state.enforce = true
  const cited = opts.citeIdx ? opts.citeIdx.map(i => ids[i]!) : ids
  const terminalExchangeId = cited.at(-1)!
  let privSends = 0
  const out = await executeVerifyFinding(
    { exchangeIds: cited, terminalExchangeId, oracle: RBAC },
    {
      factLog: log,
      personas: wsPersonas(app.origin, !opts.unranked),
      transport: wsTransport((principal, body) => {
        if (principal === 'org_a_admin' && (!opts.opMatch || body.includes(opts.opMatch)))
          privSends += 1
      }),
      hostRolePremises: [
        {
          kind: 'whitebox_guard',
          hostVerified: true,
          operationKey: `POST ${GQL}#gql:mutation:${opName}`,
          file: 'src/resolvers/workspace.resolver.ts',
          line: 42,
          symbol: opName,
          guardPattern: 'RoleGuard(admin)',
          requiredRole: 'admin',
          scope: 'target',
        },
      ],
    },
  )
  return { out, privSends, log, cited, terminalExchangeId, origin: app.origin }
}

const CREATE_ITEM_Q =
  'mutation CreateItem($input: ItemInput!) { createItem(input: $input) { id name slug } }'

test('loopback: leaky createItem (unique name + slug) confirms in <= 2 privileged sends/round; clean twin 0 FP', async t => {
  const steps = [
    gqlStep('org_a_admin', CREATE_ITEM_Q, () => ({
      input: { name: 'Alpha Item', slug: 'alpha-item' },
    })),
    gqlStep('org_a_admin', 'query ListItems { listItems { id name slug } }'),
    gqlStep('org_a_member', CREATE_ITEM_Q, () => ({
      input: { name: 'Beta Item', slug: 'beta-item' },
    })),
  ]

  const leaky = await runWsVerify(
    t,
    { enforce: false, uniqueSlug: true, opMatch: 'createItem(' },
    steps,
    'createItem',
  )
  assert.equal(leaky.out.verified, true, JSON.stringify(leaky.out))
  assert.ok(leaky.privSends >= 2 && leaky.privSends <= 4, `<=2/round, got ${leaky.privSends}`)

  const nameOnly = await runWsVerify(
    t,
    { enforce: false, uniqueSlug: false, opMatch: 'createItem(' },
    steps,
    'createItem',
  )
  assert.equal(nameOnly.out.verified, true, JSON.stringify(nameOnly.out))
  assert.equal(nameOnly.privSends, 2, 'up-front salt alone succeeds in 1 send/round')

  const twin = await runWsVerify(t, { enforce: true, uniqueSlug: true }, steps, 'createItem')
  assert.equal(twin.out.verified, false, JSON.stringify(twin.out))

  const lateTwin = await runWsVerify(
    t,
    { enforce: false, uniqueSlug: true, flipAfterRecord: true },
    steps,
    'createItem',
  )
  assert.equal(lateTwin.out.verified, false, JSON.stringify(lateTwin.out))
  assert.ok(!lateTwin.out.verified && lateTwin.out.rejectedBy === `kernel:${RBAC}`)

  const stuck = await runWsVerify(
    t,
    { enforce: false, uniqueSlug: true, alwaysConflictCreate: true },
    steps,
    'createItem',
  )
  const counters: VerifyTelemetryCounterEvent[] = []
  const stuckReplay = await replayTraceWithHostCanaries({
    sourceLog: stuck.log,
    exchangeIds: stuck.cited,
    terminalExchangeId: stuck.terminalExchangeId,
    oracle: RBAC,
    personas: wsPersonas(stuck.origin),
    transport: wsTransport(),
    emitTelemetryCounter: ev => counters.push(ev),
  })
  assert.ok(!stuckReplay.ok && stuckReplay.failureCode === 'privileged_control_rejected')
  assert.ok(
    counters.some(c => c.counter === 'verify.witness_replay.priv_control_conflict_retry_exhausted'),
  )
})

test('loopback: deleteOneGroup on consumed id settles as preflight_privileged_control_rejected / glue / needs_follow_up', async t => {
  const delQ = 'mutation DeleteOneGroup($id: ID!) { deleteOneGroup(id: $id) { id } }'
  const steps = [
    gqlStep('org_a_admin', delQ, () => ({ id: 'grp_pre_1' })),
    gqlStep('org_a_admin', 'query ListGroups { listGroups { id label } }'),
    gqlStep('org_a_member', delQ, () => ({ id: 'grp_pre_2' })),
  ]

  const run = await runWsVerify(
    t,
    { enforce: false, opMatch: 'deleteOneGroup(' },
    steps,
    'deleteOneGroup',
  )
  assert.equal(run.out.verified, false, JSON.stringify(run.out))
  assert.equal(run.out.failureCode, 'privileged_control_rejected')
  assert.equal(run.out.rejectedBy, 'witness_replay')
  assert.equal(run.out.nextHint, nextHintFor('privileged_control_rejected'))
  assert.notEqual(run.out.nextHint, nextHintFor('no_such_failure_code'))
  // A structural GraphQL delete never replays against the probe target: no twin fixture -> fail closed unsent.
  assert.equal(
    run.privSends,
    0,
    'delete-shaped privileged control is never sent against the target',
  )
  assert.match(String(run.out.reason), /as org_a_admin would consume the probe target/)

  const reports: Array<{ status?: string; proofGapReason?: string }> = []
  const settled = settleVerifyFindingRejection(
    { report: entry => reports.push(entry) },
    null,
    { oracle: RBAC, terminalExchangeId: run.terminalExchangeId },
    run.out,
    run.cited,
    [],
    null,
    factLogExchangeResolver(run.log),
  )
  assert.ok(settled)
  assert.equal(settled.reason, 'preflight_privileged_control_rejected')
  assert.equal(settled.rejectClass, 'glue')
  assert.equal(classifyKernelRejectCode('preflight_privileged_control_rejected'), 'glue')
  assert.equal(reports[0]?.status, 'needs_follow_up')
  assert.equal(reports[0]?.proofGapReason, 'glue:preflight_privileged_control_rejected')

  const twin = await runWsVerify(t, { enforce: true }, steps, 'deleteOneGroup')
  assert.equal(twin.out.verified, false, JSON.stringify(twin.out))
})

test('loopback: assignRoleToMember when already assigned rejects with privileged_control_rejected in 1 send', async t => {
  const assignQ =
    'mutation AssignRoleToMember($roleId: ID!, $memberId: ID!) { assignRoleToMember(roleId: $roleId, memberId: $memberId) { assigned } }'
  const steps = [
    gqlStep('org_a_admin', assignQ, () => ({ roleId: 'rol_admin_1', memberId: 'mem_user_1' })),
    gqlStep('org_a_member', assignQ, () => ({ roleId: 'rol_admin_1', memberId: 'mem_user_2' })),
  ]

  const run = await runWsVerify(
    t,
    { enforce: false, opMatch: 'assignRoleToMember(' },
    steps,
    'assignRoleToMember',
  )
  assert.equal(run.out.verified, false, JSON.stringify(run.out))
  assert.equal(run.out.failureCode, 'privileged_control_rejected')
  assert.equal(run.out.rejectedBy, 'witness_replay')
  assert.equal(run.privSends, 1)

  const twin = await runWsVerify(t, { enforce: true }, steps, 'assignRoleToMember')
  assert.equal(twin.out.verified, false, JSON.stringify(twin.out))
})

test('loopback: repeatable GraphQL editProviderConfig preserves leaky confirmation and clean twin rejection', async t => {
  const editQ =
    'mutation EditProvider($input: EditProviderInput!) { editProviderConfig(input: $input) { id name } }'
  const steps = [
    gqlStep(
      'org_a_admin',
      'mutation CreateProvider($input: ProviderInput!) { createProviderConfig(input: $input) { id } }',
      () => ({ input: { type: 'OIDC' } }),
    ),
    gqlStep('org_a_admin', editQ, prev => ({
      input: {
        id: ((prev[0]!.data as Rec).createProviderConfig as Rec).id,
        name: 'Corporate identity provider',
      },
    })),
    gqlStep('org_a_admin', 'query ListProviders { listProviderConfigs { id type name } }'),
    gqlStep('org_a_member', editQ, prev => ({
      input: {
        id: ((prev[0]!.data as Rec).createProviderConfig as Rec).id,
        name: 'Provider renamed by member',
      },
    })),
  ]
  const leaky = await runWsVerify(
    t,
    { enforce: false, citeIdx: [0, 1, 3] },
    steps,
    'editProviderConfig',
  )
  assert.equal(leaky.out.verified, true, JSON.stringify(leaky.out))
  const twin = await runWsVerify(
    t,
    { enforce: true, citeIdx: [0, 1, 3] },
    steps,
    'editProviderConfig',
  )
  assert.equal(twin.out.verified, false, JSON.stringify(twin.out))
})

test('rejection detail names a denied lower-ranked privileged persona (unranked vault, inverted citation)', async t => {
  const assignQ =
    'mutation AssignRoleToMember($roleId: ID!, $memberId: ID!) { assignRoleToMember(roleId: $roleId, memberId: $memberId) { assigned } }'
  const steps = [
    gqlStep('org_a_member', assignQ, () => ({ roleId: 'rol_admin_1', memberId: 'mem_user_3' })),
    gqlStep('org_a_admin', assignQ, () => ({ roleId: 'rol_admin_1', memberId: 'mem_user_4' })),
  ]
  const run = await runWsVerify(t, { enforce: true, unranked: true }, steps, 'assignRoleToMember')
  assert.equal(run.out.verified, false, JSON.stringify(run.out))
  assert.equal(run.out.failureCode, 'privileged_control_rejected')
  assert.match(String(run.out.reason), /rejected as org_a_member \(HTTP 200, denied/)
})

test('camelCase unique-name conflict naming its key salts hyphen-free and confirms; clean twin 0 FP', async t => {
  const steps = [
    gqlStep('org_a_admin', CREATE_ITEM_Q, () => ({
      input: { name: 'customField', note: 'Quarterly planning notes for review' },
    })),
    gqlStep('org_a_admin', 'query ListItems { listItems { id name slug } }'),
    gqlStep('org_a_member', CREATE_ITEM_Q, () => ({
      input: { name: 'customFieldTwo', note: 'Member planning notes for review' },
    })),
  ]
  const run = await runWsVerify(
    t,
    { enforce: false, opMatch: 'createItem(', uniqueSlug: false },
    steps,
    'createItem',
  )
  assert.equal(run.out.verified, true, JSON.stringify(run.out))
  const twin = await runWsVerify(
    t,
    { enforce: true, opMatch: 'createItem(', uniqueSlug: false },
    steps,
    'createItem',
  )
  assert.equal(twin.out.verified, false, JSON.stringify(twin.out))
})
