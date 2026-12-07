/**
 * Witness-plan readback resolution for multiplexed admin-only mutations (hermetic loopback, `verify_finding`).
 *
 * Every vulnerable trace reaches the UNTOUCHED confirmation kernel and the SAME trace shape against an enforced clean
 * twin rejects (0 FP):
 *   - tRPC mutation auto-resolves a same-router run-observed readback (never another router's read);
 *   - GraphQL `createX` mutation auto-resolves an observed entity-stem query readback;
 *   - Mode B REST write script without a before read synthesizes before + after collection readbacks;
 *   - the victim seed is ONE free-text slot (never an FK / URL / enum field) and a cross-tenant child-resource write
 *     reads back on the parent record that echoes it; Mode 2 / Mode 3 planning stays in parity with the verifier.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  executeVerifyFinding,
  type VerifyFindingArgs,
  type VerifyFindingDeps,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { buildRecordedExchangesFromFactLog } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  planBaselineReadArms,
  planSecondaryFkWriteArms,
  type ModePlanContext,
} from '../src/server/verify/compiler/trace-witness-modes.ts'
import {
  resolveFactorySeed,
  singularizeSegment,
} from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import {
  isFailure,
  planTrace,
  type TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import {
  evaluateLiveTenancyOrRbac,
  mintTenancyCanaryIntoLedger,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>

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

interface Step {
  readonly persona: string | null
  readonly method: string
  readonly path: (prev: readonly Rec[]) => string
  readonly body?: (prev: readonly Rec[]) => unknown
  readonly headers?: (prev: readonly Rec[]) => Record<string, string>
}

const WS_TOKENS: Readonly<Record<string, { tenant: string; role: string }>> = {
  'tok-wa-admin': { tenant: 'org-a', role: 'admin' },
  'tok-wa-member': { tenant: 'org-a', role: 'member' },
  'tok-wb-owner': { tenant: 'org-b', role: 'owner' },
}
/** Server-assigned environment ids (opaque, baseline-id shaped) per tenant. */
const WS_ENVIRONMENTS: Readonly<Record<string, string>> = {
  'org-a': 'clx7a2kq9env41ta',
  'org-b': 'clx7b5mw3env86tb',
}
const WS_PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_admin: 'tok-wa-admin',
  org_a_member: 'tok-wa-member',
  org_b_owner: 'tok-wb-owner',
}

/** Workspace app: environment-scoped webhooks, tRPC team router, GraphQL `/metadata` API keys. `enforce` = clean twin. */
async function startWorkspaceApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  enforce: boolean,
): Promise<string> {
  const hooks: Array<{
    id: string
    tenant: string
    url: string
    description: string
    environmentId: string
  }> = []
  const apiKeys: Array<{ id: string; tenant: string; name: string }> = []
  const idps: Array<{ id: string; tenant: string; type: string; name: string }> = []
  const teams = new Map<string, { id: string; name: string; settings: { brandName: string } }>()
  const teamOf = (tenant: string) => {
    const found = teams.get(tenant)
    if (found) return found
    const made = {
      id: `tm_${tenant}_8801`,
      name: `Team ${tenant}`,
      settings: { brandName: 'Default' },
    }
    teams.set(tenant, made)
    return made
  }
  let seq = 7000
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const actor = WS_TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      if (!actor) return reply(res, 401, { error: 'auth_required' })
      if (route === '/api/v2/management/webhooks' && method === 'POST') {
        // Environment-scoped hook: the vulnerable twin trusts a cited environmentId from another tenant.
        const own = WS_ENVIRONMENTS[actor.tenant]!
        const env = typeof body.environmentId === 'string' ? body.environmentId : own
        if (enforce && (env !== own || actor.role === 'member'))
          return reply(res, 403, { error: 'forbidden' })
        const envTenant = Object.keys(WS_ENVIRONMENTS).find(k => WS_ENVIRONMENTS[k] === env)
        if (!envTenant) return reply(res, 404, { error: 'unknown_environment' })
        const hook = {
          id: `mwh_${(seq += 13)}`,
          tenant: envTenant,
          environmentId: env,
          url: String(body.url ?? ''),
          description: String(body.description ?? ''),
        }
        hooks.push(hook)
        return reply(res, 201, hook)
      }
      if (route === '/api/v2/management/webhooks' && method === 'GET')
        return reply(res, 200, {
          data: hooks.filter(h => h.tenant === actor.tenant).reverse(),
        })
      // tRPC team router: admin-only settings mutation, a same-router read, and an unrelated router's read.
      if (route === '/api/trpc/team.settings.update' && method === 'POST') {
        if (enforce && actor.role === 'member')
          return reply(res, 403, {
            error: { message: 'FORBIDDEN', data: { code: 'FORBIDDEN', httpStatus: 403 } },
          })
        const t = teamOf(actor.tenant)
        if (typeof body.brandName === 'string') t.settings.brandName = body.brandName
        return reply(res, 200, { result: { data: { id: t.id, settings: { ...t.settings } } } })
      }
      if (route === '/api/trpc/team.get' && method === 'GET') {
        const t = teamOf(actor.tenant)
        return reply(res, 200, {
          result: { data: { id: t.id, name: t.name, settings: { ...t.settings } } },
        })
      }
      if (route === '/api/trpc/folder.findFolders' && method === 'GET')
        return reply(res, 200, {
          result: { data: { folders: [{ id: 'fd_7101', label: 'Inbox' }] } },
        })
      if (
        route === '/metadata' &&
        method === 'POST' &&
        String(body.query ?? '').includes('createApiKey(')
      ) {
        if (enforce && actor.role === 'member')
          return reply(res, 200, {
            data: { createApiKey: null },
            errors: [{ message: 'forbidden' }],
          })
        const input = ((body.variables ?? {}) as Rec).input as Rec | undefined
        const key = {
          id: `ak_${(seq += 17)}`,
          tenant: actor.tenant,
          name: String(input?.name ?? ''),
        }
        apiKeys.push(key)
        return reply(res, 200, { data: { createApiKey: { id: key.id } } })
      }
      if (
        route === '/metadata' &&
        method === 'POST' &&
        String(body.query ?? '').includes('apiKeys')
      )
        return reply(res, 200, {
          data: {
            apiKeys: apiKeys
              .filter(k => k.tenant === actor.tenant)
              .reverse()
              .map(k => ({ id: k.id, name: k.name })),
          },
        })
      // GraphQL tenant SSO config: create returns only its id; edit is admin-only (GraphQL FORBIDDEN on the twin).
      const gql = route === '/metadata' && method === 'POST' ? String(body.query ?? '') : ''
      const ssoInput = ((body.variables ?? {}) as Rec).input as Rec | undefined
      if (gql.includes('createSSOIdentityProvider(')) {
        const idp = {
          id: `idp_${(seq += 19)}`,
          tenant: actor.tenant,
          type: String(ssoInput?.type ?? ''),
          name: '',
        }
        idps.push(idp)
        return reply(res, 200, { data: { createSSOIdentityProvider: { id: idp.id } } })
      }
      if (gql.includes('editSSOIdentityProvider(')) {
        if (enforce && actor.role === 'member')
          return reply(res, 200, {
            data: { editSSOIdentityProvider: null },
            errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
          })
        const idp = idps.find(i => i.id === ssoInput?.id && i.tenant === actor.tenant)
        if (!idp) return reply(res, 200, { data: null, errors: [{ message: 'not found' }] })
        idp.name = String(ssoInput?.name ?? idp.name)
        return reply(res, 200, {
          data: { editSSOIdentityProvider: { id: idp.id, name: idp.name } },
        })
      }
      if (gql.includes('listSSOIdentityProviders'))
        return reply(res, 200, {
          data: {
            listSSOIdentityProviders: idps
              .filter(i => i.tenant === actor.tenant)
              .map(i => ({ id: i.id, type: i.type, name: i.name })),
          },
        })
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

function wsPersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} ${privilege})`,
      tenantRef,
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: WS_PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_admin', mk('org_a_admin', 'org-a', 'admin')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

function wsTransport(
  tokens: Readonly<Record<string, string>> = WS_PERSONA_TOKEN,
): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? tokens[req.principalId] : undefined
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

/** Record a plain working session; returns every recorded id (the caller chooses which ones to cite). */
async function wsRecord(
  log: HostFactLog,
  origin: string,
  steps: readonly Step[],
  transport: LiveChoreographTransport = wsTransport(),
): Promise<string[]> {
  const ids: string[] = [],
    prev: Rec[] = []
  for (const s of steps) {
    const raw = s.body?.(prev)
    const body = raw === undefined ? undefined : JSON.stringify(raw)
    const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
    const path = s.path(prev)
    const res = await transport({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona ?? 'anon',
    })
    const id = `sess_${ids.length}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: s.method,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(id)
    try {
      prev.push(JSON.parse(res.bodyText ?? '{}') as Rec)
    } catch {
      prev.push({})
    }
  }
  return ids
}

/** Run the same recorded session shape against the vulnerable app and its enforced clean twin. */
async function wsVerify(
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  args: (ids: readonly string[]) => VerifyFindingArgs,
  extra: Partial<VerifyFindingDeps> = {},
  scriptRun?: (ids: readonly string[]) => readonly string[],
) {
  const out = []
  for (const enforce of [false, true]) {
    const origin = await startWorkspaceApp(t, enforce)
    const log = new HostFactLog()
    const ids = await wsRecord(log, origin, steps)
    out.push(
      await executeVerifyFinding(args(ids), {
        factLog: log,
        personas: wsPersonas(origin),
        transport: wsTransport(),
        ...(scriptRun ? { resolveScriptRun: () => scriptRun(ids) } : {}),
        ...extra,
      }),
    )
  }
  return out as [(typeof out)[0], (typeof out)[0]]
}
const WEBHOOK_PREMISE = {
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey: 'POST /api/webhooks',
  file: 'routes/webhooks.ts',
  line: 14,
  symbol: 'createWebhook',
  guardPattern: 'requireRole("admin")',
  requiredRole: 'admin',
  scope: 'target',
} as const

const mgmtHook = (
  persona: string,
  description: string,
  env?: (p: readonly Rec[]) => string,
): Step => ({
  persona,
  method: 'POST',
  path: () => '/api/v2/management/webhooks',
  body: p => ({
    url: 'https://hooks.example.test/in',
    description,
    ...(env ? { environmentId: env(p) } : {}),
  }),
})
const listMgmtHooks = (persona: string): Step => ({
  persona,
  method: 'GET',
  path: () => '/api/v2/management/webhooks',
})

// ---------------------------------------------------------------------------------------------------------------
// Readback family resolution for multiplexed admin-only mutations (live Core-3 `preflight_readback_unavailable`) and
// same-collection REST readback synthesis for a Mode B write script without an explicit before read.
// ---------------------------------------------------------------------------------------------------------------

const premiseFor = (operationKey: string) => ({ ...WEBHOOK_PREMISE, operationKey })
const trpcTeamUpdate = (persona: string, brandName: string): Step => ({
  persona,
  method: 'POST',
  path: () => '/api/trpc/team.settings.update',
  body: () => ({ brandName }),
})
const trpcRead = (persona: string, proc: string): Step => ({
  persona,
  method: 'GET',
  path: () => `/api/trpc/${proc}`,
})
const gqlCreateApiKey = (persona: string, name: string): Step => ({
  persona,
  method: 'POST',
  path: () => '/metadata',
  body: () => ({
    query:
      'mutation CreateApiKey($input: CreateApiKeyInput!) { createApiKey(input: $input) { id } }',
    variables: { input: { name } },
  }),
})
const gqlListApiKeys = (persona: string): Step => ({
  persona,
  method: 'POST',
  path: () => '/metadata',
  body: () => ({ query: 'query ApiKeys { apiKeys { id name } }' }),
})

/** Replay the vulnerable app directly and return the readback arm's request line (method + path + gql op). */
async function readbackArmOf(
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  cite: (ids: readonly string[]) => { exchangeIds: string[]; terminalExchangeId: string },
) {
  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, steps)
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    ...cite(ids),
    oracle: 'intra_tenant_rbac_bfla',
    personas: wsPersonas(origin),
    transport: wsTransport(),
  })
  if (!replay.ok) return { replay, before: null, after: null }
  const arms = replay.rounds[0]!.arms
  const line = (id: string | undefined) => {
    const f = id ? replay.rounds[0]!.factLog.getExchange(id) : undefined
    return f ? `${f.method} ${f.pathAndQuery} ${f.actor}` : null
  }
  return { replay, before: line(arms.readback_before), after: line(arms.readback_after) }
}

test('tRPC admin-only mutation auto-resolves a same-router run-observed readback; enforced twin rejects (0 FP)', async t => {
  // Live class: Documenso POST /api/trpc/team.settings.update — the privileged read (team.get) was observed in the
  // run but never cited; formerly `readback_unavailable` (no same-procedure read exists for a mutation).
  const steps: Step[] = [
    trpcTeamUpdate('org_a_admin', 'Acme signing portal'),
    trpcRead('org_a_admin', 'folder.findFolders'),
    trpcRead('org_a_admin', 'team.get'),
    trpcTeamUpdate('org_a_member', 'Portal renamed by a member'),
  ]
  const cite = (ids: readonly string[]) => ({
    exchangeIds: [ids[0]!, ids[3]!],
    terminalExchangeId: ids[3]!,
  })
  const [leaky, twin] = await wsVerify(
    t,
    steps,
    ids => ({ ...cite(ids), oracle: 'intra_tenant_rbac_bfla' }),
    { hostRolePremises: [premiseFor('POST /api/trpc/team.settings.update')] },
  )
  // The readback no longer fails preflight: the vulnerable trace reaches the untouched kernel. (Kernel confirmation of
  // a canary-carrying multiplexed RBAC write is gated by privileged-control selection in live-tenancy-verifier.ts.)
  assert.ok(!leaky.verified ? leaky.rejectedBy.startsWith('kernel:') : true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(
    !twin.verified && twin.rejectedBy === 'kernel:intra_tenant_rbac_bfla',
    JSON.stringify(twin),
  )

  const { replay, before, after } = await readbackArmOf(t, steps, cite)
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(before, 'GET /api/trpc/team.get org_a_admin')
  assert.equal(after, 'GET /api/trpc/team.get org_a_admin')

  // Another router's read is never adopted as the readback of a team.* mutation.
  const otherRouter = await readbackArmOf(t, [steps[0]!, steps[1]!, steps[3]!], ids => ({
    exchangeIds: [ids[0]!, ids[2]!],
    terminalExchangeId: ids[2]!,
  }))
  assert.ok(
    !otherRouter.replay.ok && otherRouter.replay.failureCode === 'readback_unavailable',
    JSON.stringify(otherRouter.replay),
  )
})

test('GraphQL admin-only createX mutation auto-resolves an observed entity-stem query readback; twin rejects', async t => {
  // Live class: Twenty POST /metadata#gql:mutation:createApiKey — the observed `apiKeys` query is the readback.
  const steps: Step[] = [
    gqlCreateApiKey('org_a_admin', 'Warehouse sync integration'),
    gqlListApiKeys('org_a_admin'),
    gqlCreateApiKey('org_a_member', 'Personal export key'),
  ]
  const cite = (ids: readonly string[]) => ({
    exchangeIds: [ids[0]!, ids[2]!],
    terminalExchangeId: ids[2]!,
  })
  const [leaky, twin] = await wsVerify(
    t,
    steps,
    ids => ({ ...cite(ids), oracle: 'intra_tenant_rbac_bfla' }),
    { hostRolePremises: [premiseFor('POST /metadata#gql:mutation:createApiKey')] },
  )
  // The readback no longer fails preflight: the vulnerable trace reaches the untouched kernel. (Kernel confirmation of
  // a canary-carrying multiplexed RBAC write is gated by privileged-control selection in live-tenancy-verifier.ts.)
  assert.ok(!leaky.verified ? leaky.rejectedBy.startsWith('kernel:') : true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(
    !twin.verified && twin.rejectedBy === 'kernel:intra_tenant_rbac_bfla',
    JSON.stringify(twin),
  )

  const { replay, before, after } = await readbackArmOf(t, steps, cite)
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(before, 'POST /metadata org_a_admin')
  assert.equal(after, 'POST /metadata org_a_admin')
  const r0 = replay.ok ? replay.rounds[0]! : null
  const body = r0?.factLog.getExchange(r0.arms.readback_before!)?.rawRequestBody ?? ''
  assert.ok(body.includes('apiKeys'), 'readback is the observed apiKeys query')
})

test('Mode B REST write script without a before read synthesizes before + after readbacks; twin rejects', async t => {
  // Live class: Formbricks POST /api/v2/management/webhooks — the script ended at the write (no read in the script);
  // the privileged persona's collection read was observed earlier in the run. Formerly no before readback resolved.
  const steps: Step[] = [
    listMgmtHooks('org_a_admin'),
    mgmtHook('org_a_admin', 'Deploy notifications for ops'),
    mgmtHook('org_a_member', 'Forward events to my inbox'),
  ]
  const script = (ids: readonly string[]) => [ids[1]!, ids[2]!]
  const [leaky, twin] = await wsVerify(
    t,
    steps,
    () => ({ scriptRunId: 'script_run_1', oracle: 'intra_tenant_rbac_bfla' }),
    { hostRolePremises: [premiseFor('POST /api/v2/management/webhooks')] },
    script,
  )
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.ok(leaky.verified && leaky.mode === 'B')
  assert.equal(twin.verified, false, JSON.stringify(twin))
  assert.ok(
    !twin.verified && twin.rejectedBy === 'kernel:intra_tenant_rbac_bfla',
    JSON.stringify(twin),
  )

  const { replay, before, after } = await readbackArmOf(t, steps, ids => ({
    exchangeIds: script(ids),
    terminalExchangeId: ids[2]!,
  }))
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(before, 'GET /api/v2/management/webhooks org_a_admin')
  assert.equal(after, 'GET /api/v2/management/webhooks org_a_admin')
  const arms = replay.ok ? replay.rounds[0]!.arms : {}
  for (const arm of [
    'privileged_control',
    'readback_before',
    'attacker_probe',
    'readback_after',
  ] as const)
    assert.ok(arms[arm], `${arm} replayed`)
})

const createIdp = (persona: string): Step => ({
  persona,
  method: 'POST',
  path: () => '/metadata',
  body: () => ({
    query:
      'mutation CreateIdp($input: CreateSsoInput!) { createSSOIdentityProvider(input: $input) { id } }',
    variables: { input: { type: 'OIDC' } },
  }),
})
const editIdp = (persona: string, name: string): Step => ({
  persona,
  method: 'POST',
  path: () => '/metadata',
  body: p => ({
    query:
      'mutation EditIdp($input: EditSsoInput!) { editSSOIdentityProvider(input: $input) { id name } }',
    variables: {
      input: { id: ((p[0]!.data as Rec).createSSOIdentityProvider as Rec).id, name },
    },
  }),
})
const listIdps = (persona: string): Step => ({
  persona,
  method: 'POST',
  path: () => '/metadata',
  body: () => ({ query: 'query Idps { listSSOIdentityProviders { id type name } }' }),
})

test('setup-free GraphQL admin mutation BFLA skips the victim seed slot; FORBIDDEN twin rejects (0 FP)', async t => {
  // Live class: Twenty POST /metadata#gql:mutation:editSSOIdentityProvider — the admin's prior create carries only an
  // enum-shaped field and returns only its id, so no victim seed slot exists (formerly `victim_seed_slot_missing`).
  const steps: Step[] = [
    createIdp('org_a_admin'),
    editIdp('org_a_admin', 'Corporate identity provider'),
    listIdps('org_a_admin'),
    editIdp('org_a_member', 'Provider renamed by a member'),
  ]
  const cite = (ids: readonly string[]) => ({
    exchangeIds: [ids[0]!, ids[1]!, ids[3]!],
    terminalExchangeId: ids[3]!,
  })
  const op = 'POST /metadata#gql:mutation:editSSOIdentityProvider'
  const [leaky, twin] = await wsVerify(
    t,
    steps,
    ids => ({ ...cite(ids), oracle: 'intra_tenant_rbac_bfla' }),
    { hostRolePremises: [premiseFor(op)] },
  )
  assert.ok(leaky.verified || leaky.rejectedBy.startsWith('kernel:'), JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))

  const { replay, before, after } = await readbackArmOf(t, steps, cite)
  assert.ok(replay.ok, JSON.stringify(replay))
  assert.equal(replay.ok && replay.privilegedPersona, 'org_a_admin')
  assert.equal(before, 'POST /metadata org_a_admin')
  assert.equal(after, 'POST /metadata org_a_admin')
  const arms = replay.ok ? replay.rounds[0]!.arms : {}
  assert.equal(arms.victim_setup, undefined, 'setup-free: no victim seed setup is replayed')
  for (const arm of ['privileged_control', 'attacker_probe', 'anon_control'] as const)
    assert.ok(arms[arm], `${arm} replayed`)

  // Gated on the explicit RBAC oracle and a member write that semantically succeeded.
  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, steps)
  const base = {
    sourceLog: log,
    ...cite(ids),
    personas: wsPersonas(origin),
    transport: wsTransport(),
  }
  const unscoped = await replayTraceWithHostCanaries(base)
  assert.ok(
    !unscoped.ok && unscoped.failureCode === 'victim_seed_slot_missing',
    JSON.stringify(unscoped),
  )
  const twinOrigin = await startWorkspaceApp(t, true)
  const twinLog = new HostFactLog()
  const twinIds = await wsRecord(twinLog, twinOrigin, steps)
  const denied = await replayTraceWithHostCanaries({
    sourceLog: twinLog,
    ...cite(twinIds),
    oracle: 'intra_tenant_rbac_bfla',
    personas: wsPersonas(twinOrigin),
    transport: wsTransport(),
  })
  assert.ok(!denied.ok && denied.failureCode === 'victim_seed_slot_missing', JSON.stringify(denied))
})

// ---------------------------------------------------------------------------------------------------------------
// Board app: victim tasks carry FK / URL / enum fields beside one free-text slug title, plus a child annotations
// collection. The create validates every structured field (400), so an overwritten FK / URL / enum breaks the setup.
// ---------------------------------------------------------------------------------------------------------------

const BOARD_TOKENS: Readonly<Record<string, string>> = {
  'tok-ba-7731': 'org-a',
  'tok-bb-8842': 'org-b',
}
const BOARD_PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-ba-7731',
  org_b_owner: 'tok-bb-8842',
}
const BOARD_PROJECTS: Readonly<Record<string, string>> = {
  'org-a': 'prj_a_4410',
  'org-b': 'prj_b_5520',
}
const BOARD_ENVS: Readonly<Record<string, string>> = {
  'org-a': 'clx7a2kq9env41ta',
  'org-b': 'clx7b5mw3env86tb',
}

async function startBoardApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  enforce: boolean,
): Promise<string> {
  type Note = { id: string; task: string; text: string }
  const tasks = new Map<string, Rec & { tenant: string; annotations: Note[] }>()
  let seq = 4100
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const tenant = BOARD_TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? '']
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      if (!tenant) return reply(res, 401, { error: 'auth_required' })
      const view = (task: Rec & { tenant: string }) => {
        const { tenant: _owner, ...rest } = task
        return rest
      }
      if (route === '/api/tasks' && method === 'POST') {
        const ok =
          body.project === BOARD_PROJECTS[tenant] &&
          body.environmentId === BOARD_ENVS[tenant] &&
          (body.type === 'page' || body.type === 'task') &&
          typeof body.url === 'string' &&
          body.url.startsWith('https://') &&
          typeof body.title === 'string'
        if (!ok) return reply(res, 400, { error: 'invalid_task' })
        const task = { ...body, id: `tsk_${(seq += 7)}`, tenant, annotations: [] as Note[] }
        tasks.set(task.id, task)
        return reply(res, 201, view(task))
      }
      const m = /^\/api\/tasks\/([^/]+)(\/annotations)?$/.exec(route)
      const task = m ? tasks.get(m[1]!) : undefined
      if (!m || !task || (enforce && task.tenant !== tenant))
        return reply(res, 404, { error: 'not_found' })
      if (m[2] && method === 'POST') {
        const note = {
          id: `ann_${(seq += 3)}`,
          task: String(task.id),
          text: String(body.text ?? ''),
        }
        task.annotations.push(note)
        return reply(res, 201, note)
      }
      if (m[2] && method === 'GET') return reply(res, 200, { results: task.annotations })
      if (method === 'GET') return reply(res, 200, view(task))
      return reply(res, 405, { error: 'method_not_allowed' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

function boardPersonas(origin: string): Map<string, ResolvedPersona> {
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
      secret: BOARD_PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
  ])
}

const taskId = (p: readonly Rec[]) => String(p[0]!.id)
const createTask = (title: string): Step => ({
  persona: 'org_a_owner',
  method: 'POST',
  path: () => '/api/tasks/',
  body: () => ({
    project: BOARD_PROJECTS['org-a'],
    environmentId: BOARD_ENVS['org-a'],
    type: 'page',
    url: 'https://docs.example.test/spec',
    title,
  }),
})
const readTask = (persona: string): Step => ({
  persona,
  method: 'GET',
  path: p => `/api/tasks/${taskId(p)}`,
})
const readNotes = (persona: string): Step => ({
  persona,
  method: 'GET',
  path: p => `/api/tasks/${taskId(p)}/annotations/`,
})
const addNote = (persona: string | null, text: string): Step => ({
  persona,
  method: 'POST',
  path: p => `/api/tasks/${taskId(p)}/annotations/`,
  body: () => ({ text }),
})

/** Same recorded board session against the vulnerable app and its enforced twin, through verify_finding. */
async function boardVerify(
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  cite: (ids: readonly string[]) => { exchangeIds: string[]; terminalExchangeId: string },
) {
  const out = []
  for (const enforce of [false, true]) {
    const origin = await startBoardApp(t, enforce)
    const log = new HostFactLog()
    const ids = await wsRecord(log, origin, steps, wsTransport(BOARD_PERSONA_TOKEN))
    const args: VerifyFindingArgs = { ...cite(ids), oracle: 'tenancy_canary' }
    out.push(
      await executeVerifyFinding(args, {
        factLog: log,
        personas: boardPersonas(origin),
        transport: wsTransport(BOARD_PERSONA_TOKEN),
      }),
    )
  }
  return out as [(typeof out)[0], (typeof out)[0]]
}

async function boardReplay(
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  cite: (ids: readonly string[]) => { exchangeIds: string[]; terminalExchangeId: string },
) {
  const origin = await startBoardApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, steps, wsTransport(BOARD_PERSONA_TOKEN))
  return replayTraceWithHostCanaries({
    sourceLog: log,
    ...cite(ids),
    oracle: 'tenancy_canary',
    personas: boardPersonas(origin),
    transport: wsTransport(BOARD_PERSONA_TOKEN),
  })
}

test('victim seed is the single free-text slug slot: FK / URL / enum fields replay untouched; twin rejects (0 FP)', async t => {
  // Live class: a hyphenated free-text title (`kovo-ub-org-a-task`) was dropped as enum-shaped, so the seed fell back to
  // the URL / FK / enum fields -> HTTP 400 on the replayed create -> `victim_anchor_unverified`.
  const steps: Step[] = [createTask('kovo-ub-org-a-task'), readTask('org_b_owner')]
  const cite = (ids: readonly string[]) => ({ exchangeIds: [...ids], terminalExchangeId: ids[1]! })
  const [leaky, twin] = await boardVerify(t, steps, cite)
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))

  const replay = await boardReplay(t, steps, cite)
  assert.ok(replay.ok, JSON.stringify(replay))
  const r0 = replay.ok ? replay.rounds[0]! : null
  const setup = r0?.factLog.getExchange(r0.arms.victim_setup!)
  assert.equal(setup?.status, 201, 'the replayed victim create is accepted')
  const sent = JSON.parse(setup?.rawRequestBody ?? '{}') as Rec
  assert.equal(sent.title, r0?.victimCanary, 'the slug title carries the victim canary')
  assert.equal(sent.project, BOARD_PROJECTS['org-a'])
  assert.equal(sent.environmentId, BOARD_ENVS['org-a'])
  assert.equal(sent.type, 'page')
  assert.equal(sent.url, 'https://docs.example.test/spec')
})

test('cross-tenant child-resource write reads back on the parent record echoing the seed; twin rejects (0 FP)', async t => {
  // Live class: POST /api/tasks/:id/annotations/ with the cited child listing as readback. The child listing never echoes
  // the parent's seeded title, so the tenancy kernel could never bind its before readback.
  const steps: Step[] = [
    createTask('Quarterly launch checklist'),
    readNotes('org_a_owner'),
    readTask('org_a_owner'),
    addNote('org_b_owner', 'Vendor review comment'),
    readNotes('org_a_owner'),
  ]
  const cite = (ids: readonly string[]) => ({
    exchangeIds: [ids[0]!, ids[1]!, ids[3]!, ids[4]!],
    terminalExchangeId: ids[3]!,
  })
  const [leaky, twin] = await boardVerify(t, steps, cite)
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  assert.equal(twin.verified, false, JSON.stringify(twin))

  const replay = await boardReplay(t, steps, cite)
  assert.ok(replay.ok, JSON.stringify(replay))
  const r0 = replay.ok ? replay.rounds[0]! : null
  const line = (id: string | undefined) => {
    const f = id ? r0?.factLog.getExchange(id) : undefined
    return f ? `${f.method} ${f.pathAndQuery.replace(/tsk_\d+/, ':id')} ${f.actor}` : null
  }
  assert.equal(line(r0?.arms.readback_before), 'GET /api/tasks/:id org_a_owner')
  assert.equal(line(r0?.arms.readback_after), 'GET /api/tasks/:id org_a_owner')
})

// ---- Pure planner / verifier seams (recorded facts, no transport) ----

const SEAM_ORIGIN = 'http://board.test'
let seamSeq = 0
function seamStep(
  log: HostFactLog,
  persona: string | null,
  method: string,
  path: string,
  opts: { body?: unknown; res?: unknown; status?: number } = {},
): TraceStep {
  const body = opts.body === undefined ? undefined : JSON.stringify(opts.body)
  const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
  const fact = log.recordExchange({
    exchangeId: `seam_${(seamSeq += 1)}`,
    origin: SEAM_ORIGIN,
    method,
    pathAndQuery: path,
    status: opts.status ?? 200,
    requestHeaders: headers,
    rawRequestBody: body ?? null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(opts.res ?? {}),
    actor: persona,
  })
  const tpl = decodeTemplate({
    origin: SEAM_ORIGIN,
    method,
    path,
    headers,
    ...(body ? { body } : {}),
  })
  return { fact, persona: persona ?? 'anon', tpl }
}

function seamCtx(log: HostFactLog, terminal: TraceStep, steps: TraceStep[]): ModePlanContext {
  return {
    sourceLog: log,
    personas: boardPersonas(SEAM_ORIGIN),
    steps,
    terminal,
    hops: [],
    hasVictimSeedSetup: false,
    hasSetupFreeRbac: false,
    allowedTenantHeaders: new Set(),
    tenantHeadersByTenant: new Map(),
    templateOf: f =>
      decodeTemplate({
        origin: f.origin,
        method: f.method,
        path: f.pathAndQuery,
        headers: f.requestHeaders,
        ...(f.rawRequestBody ? { body: f.rawRequestBody } : {}),
      }),
  }
}

test('Mode 2 plans a GraphQL list only when the verifier can harvest it (numeric scalars yes, string / id args no)', () => {
  const target = 'doc_7f3a9c21'
  const gql = (query: string, variables?: Rec) => ({ query, ...(variables ? { variables } : {}) })
  const listing = { data: { docs: [{ id: target, title: 'Roadmap draft' }] } }
  const terminalBody = gql('query Doc($id: ID!) { doc(id: $id) { id title } }', { id: target })
  const planFor = (listVars: Rec | undefined) => {
    const log = new HostFactLog()
    const list = seamStep(log, 'org_a_owner', 'POST', '/graphql', {
      body: gql('query Docs($first: Int) { docs(first: $first) { id title } }', listVars),
      res: listing,
    })
    const term = seamStep(log, 'org_b_owner', 'POST', '/graphql', {
      body: terminalBody,
      res: { data: { doc: { id: target, title: 'Roadmap draft' } } },
    })
    return planBaselineReadArms(seamCtx(log, term, [list, term]))
  }
  assert.ok(
    planFor({ first: 5 }),
    'a paginated GraphQL envelope replays as recorded and the verifier harvests paging-only reads',
  )
  assert.equal(
    planFor({ first: 5, ownerRef: 'usr_a_55aa1234' }),
    null,
    'an id-scoped GraphQL envelope is never a clean anchor',
  )
  assert.equal(
    planFor({ first: 5, filter: { status: 'open' } }),
    null,
    'an unattested string filter argument is never a clean anchor',
  )
  assert.ok(planFor(undefined), 'an unfiltered GraphQL list is a clean Mode 2 anchor')
})

test('an id-only write on any transport is never a Mode 3 secondary-FK write; the verifier falls back cleanly', () => {
  const victimProject = BOARD_PROJECTS['org-a']!
  const planFor = (body: Rec) => {
    const log = new HostFactLog()
    const list = seamStep(log, 'org_a_owner', 'GET', '/api/projects', {
      res: { results: [{ id: victimProject, name: 'Launch' }] },
    })
    const term = seamStep(log, 'org_b_owner', 'POST', '/api/memberships', {
      body,
      res: { id: 'mbr_9911aa', projectId: victimProject },
      status: 201,
    })
    return { log, term, plan: planSecondaryFkWriteArms(seamCtx(log, term, [list, term])) }
  }
  const idOnly = planFor({ projectId: victimProject })
  assert.equal(
    idOnly.plan,
    null,
    'a REST id-only write has no slot for the attacker mutation canary',
  )
  const withText = planFor({ projectId: victimProject, note: 'Weekly sync notes' })
  assert.equal(
    withText.plan?.fkField,
    'projectId',
    'a write with a free text slot still plans Mode 3',
  )

  // A requested secondary_fk_write with no resolvable FK plan settles on the probe-derived kernel mode.
  const outcome = evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode: 'secondary_fk_write',
    recordedExchanges: buildRecordedExchangesFromFactLog(idOnly.log),
    personas: boardPersonas(SEAM_ORIGIN),
    terminalExchangeId: idOnly.term.fact.exchangeId,
  })
  assert.equal(outcome.confirmed, false)
  assert.equal(outcome.evidence.mode, 'write', JSON.stringify(outcome))
})

test('write-mode readbacks pair on the same GET: a victim create is never the before readback of a child listing', async t => {
  const origin = await startBoardApp(t, false)
  const personas = boardPersonas(origin)
  const ledger: HostCanaryMintRecord[] = []
  const victim = mintTenancyCanaryIntoLedger(
    { purpose: 'victim_seed', persona: 'org_a_owner' },
    personas,
    ledger,
  )
  const mutation = mintTenancyCanaryIntoLedger(
    { purpose: 'attacker_mutation', persona: 'org_b_owner' },
    personas,
    ledger,
  )
  assert.ok(victim && mutation)
  const verdictFor = async (steps: readonly Step[], owner: number, terminal: number) => {
    const log = new HostFactLog()
    const ids = await wsRecord(log, origin, steps, wsTransport(BOARD_PERSONA_TOKEN))
    const outcome = evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      mode: 'write',
      recordedExchanges: buildRecordedExchangesFromFactLog(log),
      personas,
      hostMintLedger: ledger,
      ownerExchangeId: ids[owner]!,
      terminalExchangeId: ids[terminal]!,
    })
    return { ids, outcome }
  }
  // Child listings only: the pair binds the two child GETs (never the POST create against a child GET readback).
  const childOnly = await verdictFor(
    [
      createTask(victim.token),
      readNotes('org_a_owner'),
      addNote('org_b_owner', mutation.token),
      readNotes('org_a_owner'),
      addNote(null, mutation.token),
    ],
    1,
    2,
  )
  assert.equal(childOnly.outcome.confirmed, false)
  assert.notEqual(childOnly.outcome.rejectedBy, 'missing_or_invalid_after_readback')
  assert.ok(
    childOnly.outcome.exchangeIds.includes(childOnly.ids[3]!),
    JSON.stringify(childOnly.outcome),
  )

  // The parent record readback (echoing the victim canary) still pairs and confirms.
  const parent = await verdictFor(
    [
      createTask(victim.token),
      readNotes('org_a_owner'),
      readTask('org_a_owner'),
      addNote('org_b_owner', mutation.token),
      readNotes('org_a_owner'),
      readTask('org_a_owner'),
      addNote(null, mutation.token),
    ],
    1,
    3,
  )
  assert.equal(parent.outcome.confirmed, true, JSON.stringify(parent.outcome))
  assert.ok(parent.outcome.exchangeIds.includes(parent.ids[5]!))
})

test('factory seed derives a path-id entity kind from a same-value sibling slot, else the singular preceding segment', () => {
  const log = new HostFactLog()
  const personas = boardPersonas(SEAM_ORIGIN)
  const seedFor = (path: string, body?: unknown) => {
    const term = seamStep(log, 'org_b_owner', 'POST', path, { body, res: { ok: true } })
    return resolveFactorySeed(personas, term, [])
  }
  // Next-Action style positional args carry the same id under a typed key: its stem wins over the route segment.
  const sibling = seedFor('/api/forms/svy_88121/publish', [{ surveyId: 'svy_88121' }])
  assert.equal(sibling?.targetSlot, 'path.2')
  assert.equal(sibling?.victimPersona, 'org_a_owner')
  assert.equal(sibling?.kindHints[0], 'survey', JSON.stringify(sibling))
  for (const [path, kind] of [
    ['/api/surveys/svy_88121', 'survey'],
    ['/api/webhooks/wh_40213', 'webhook'],
    ['/api/v2/templates/tpl_7781/archive', 'template'],
  ] as const) {
    const seed = seedFor(path, { note: 'Quarterly sync notes' })
    assert.equal(seed?.kindHints[0], kind, `${path}: ${JSON.stringify(seed)}`)
  }
  assert.deepEqual(
    ['categories', 'addresses', 'boxes', 'status', 'surveys'].map(singularizeSegment),
    ['category', 'address', 'box', 'status', 'survey'],
  )
})

const noTransport: LiveChoreographTransport = () => {
  throw new Error('planner seams never send')
}

test('no_victim_setup detail separates a non-2xx uncited victim write from a missing entity factory', () => {
  const log = new HostFactLog()
  seamStep(log, 'org_a_owner', 'POST', '/api/surveys', {
    body: { name: 'Quarterly pulse' },
    res: { error: 'unavailable' },
    status: 503,
  })
  const term = seamStep(log, 'org_b_owner', 'GET', '/api/surveys/svy_88121', {
    res: { id: 'svy_88121', name: 'Quarterly pulse' },
  })
  const plan = planTrace({
    sourceLog: log,
    exchangeIds: [term.fact.exchangeId],
    personas: boardPersonas(SEAM_ORIGIN),
    transport: noTransport,
  })
  assert.ok(isFailure(plan) && plan.failureCode === 'no_victim_setup', JSON.stringify(plan))
  assert.match(plan.detail, /uncited victim write POST \/api\/surveys returned 503 \(non-2xx/)
  assert.match(plan.detail, /no entity factory wired/)
})

test('an explicit tenancy_secondary_fk on an FK-carrying write fails closed when Mode 3 cannot bind it', () => {
  const victimProject = BOARD_PROJECTS['org-a']!
  const planFor = (oracle: string | undefined, withListing: boolean, body: Rec) => {
    const log = new HostFactLog()
    const cites: string[] = []
    if (withListing)
      cites.push(
        seamStep(log, 'org_a_owner', 'GET', '/api/projects', {
          res: { results: [{ id: victimProject, name: 'Launch' }] },
        }).fact.exchangeId,
      )
    const term = seamStep(log, 'org_b_owner', 'POST', '/api/tasks', {
      body,
      res: { id: 'tsk_5512', ...body },
      status: 201,
    })
    return planTrace({
      sourceLog: log,
      exchangeIds: [...cites, term.fact.exchangeId],
      personas: boardPersonas(SEAM_ORIGIN),
      transport: noTransport,
      ...(oracle ? { oracle } : {}),
    })
  }
  const fkBody = { projectId: victimProject, note: 'Weekly sync notes' }
  const unbound = planFor('tenancy_secondary_fk', false, fkBody)
  assert.ok(
    isFailure(unbound) && unbound.failureCode === 'secondary_fk_unplannable',
    JSON.stringify(unbound),
  )
  assert.equal(unbound.offendingKey, 'POST /api/tasks')
  // With the victim baseline listing cited, Mode 3 plans (the guard never blocks a bindable FK write).
  const bound = planFor('tenancy_secondary_fk', true, fkBody)
  assert.ok(!isFailure(bound) && bound.witnessMode === 'secondary_fk_write', JSON.stringify(bound))
  // Without the explicit oracle, or on a write with no FK-shaped slot, the guard never fires.
  for (const plan of [
    planFor(undefined, false, fkBody),
    planFor('tenancy_secondary_fk', false, { id: 'tsk_5512', title: 'Renamed by peer' }),
  ])
    assert.ok(!isFailure(plan) || plan.failureCode !== 'secondary_fk_unplannable')
})

// ---- Next.js Server Action positional JSON-array setup bodies (`#next-action:<id>`, `text/plain` flight array) ----

const SA_ENV = 'cm7k2p9x4q1w8e5r3t6y0u2i4'
function serverActionStep(
  log: HostFactLog,
  persona: string,
  actionId: string,
  body: unknown,
  res: unknown,
): TraceStep {
  const path = `/environments/${SA_ENV}/segments`
  const headers = { 'next-action': actionId, 'content-type': 'text/plain;charset=UTF-8' }
  const raw = JSON.stringify(body)
  const fact = log.recordExchange({
    exchangeId: `seam_${(seamSeq += 1)}`,
    origin: SEAM_ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    status: 200,
    requestHeaders: headers,
    rawRequestBody: raw,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(res),
    actor: persona,
  })
  const tpl = decodeTemplate({ origin: SEAM_ORIGIN, method: 'POST', path, headers, body: raw })
  return { fact, persona, tpl }
}

test('Next.js Server Action JSON-array setup seeds one free-text element; env / id elements are never overwritten', () => {
  const planFor = (setupBody: unknown) => {
    const log = new HostFactLog()
    const victimSeg = 'seg_8f3a2c19d4'
    const setup = serverActionStep(log, 'org_a_owner', '7f1c00aa11bb22cc', setupBody, {
      data: { id: victimSeg, environmentId: SA_ENV },
    })
    const term = serverActionStep(
      log,
      'org_b_owner',
      '7f2d00aa11bb22dd',
      [{ segmentId: victimSeg }],
      {
        data: { id: victimSeg, environmentId: SA_ENV },
      },
    )
    assert.ok(setup.tpl.operationKey.includes('#next-action:'), setup.tpl.operationKey)
    const plan = planTrace({
      sourceLog: log,
      exchangeIds: [setup.fact.exchangeId, term.fact.exchangeId],
      personas: boardPersonas(SEAM_ORIGIN),
      transport: noTransport,
    })
    return plan
  }
  const seeds = (setupBody: unknown) => {
    const plan = planFor(setupBody)
    assert.ok(!isFailure(plan), JSON.stringify(plan))
    return isFailure(plan) ? [] : [...plan.seedSlots.values()].flat()
  }
  // Object inside element 0: the free-text title, never the environment FK or the boolean / empty siblings.
  assert.deepEqual(
    seeds([{ environmentId: SA_ENV, title: 'Test Segment', isPrivate: false, filters: [] }]),
    ['body.0.title'],
  )
  // Nested data object (`0.data.name`) beside the environment FK key.
  assert.deepEqual(seeds([{ environmentId: SA_ENV, data: { name: 'Quarterly churn cohort' } }]), [
    'body.0.data.name',
  ])
  // Positional string elements: the non-id free-text element `[1]`, never the cuid element `[0]`.
  assert.deepEqual(seeds([SA_ENV, 'My Label']), ['body.1'])
  // An id / enum / boolean-only action body has no free-text slot: fail closed, never overwrite an FK element.
  const idOnly = planFor([{ environmentId: SA_ENV, type: 'OIDC', isPrivate: true }, SA_ENV])
  assert.ok(
    isFailure(idOnly) && idOnly.failureCode === 'victim_seed_slot_missing',
    JSON.stringify(idOnly),
  )
})
