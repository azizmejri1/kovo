/**
 * Non-REST intra-tenant RBAC conversion seams in the live verifier (control vs. variant, clean twins at 0 FP):
 *  - tRPC / GraphQL / Next-Action privileged-control kernel parity when the probe carries a host readback marker;
 *  - Next-Action premise matching on the action id regardless of the concrete page prefix;
 *  - structural sibling lattice premises (policy model + split-file router AST attestation) with host-bound subjects;
 *  - the shared Next.js Flight (`text/x-component`) payload decoder and its Next-Action codec wiring.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { decodeNextFlightPayload } from '../src/server/core/http/next-flight.ts'
import { attestSiblingRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import type { IntraTenantRbacInput, IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  buildHostRolePremisesFromPolicy,
  evaluateLiveTenancyOrRbac,
  type PolicyRolePremiseInput,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'https://app.example.test'
const MARK = 'kovo_rb_Q7m2Xc9Lp4Rt8Vw1Zy6Nb3'
const ACTION_ID = '7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e0a1b2c3d'
const FLIGHT_ROOT = '0:{"a":"$@1","f":"","b":"dev"}\n'
const JSON_HDRS = { accept: 'application/json', 'content-type': 'application/json' }

function personas(withEmail = false): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: 'owner' | 'member', email: string): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `${handle} (org-a ${privilege})`,
    tenantRef: 'org-a',
    privilege,
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}-placeholder`,
    canaryMarkers: privilege === 'member' ? [MARK] : [],
    ...(withEmail ? { loginConfig: { email } as ResolvedPersona['loginConfig'] } : {}),
  })
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'owner', 'owner@org-a.test')],
    ['org_a_member', mk('org_a_member', 'member', 'member@org-a.test')],
  ])
}

type Rec = Partial<RecordedRequestExchange> &
  Pick<RecordedRequestExchange, 'exchangeId' | 'method' | 'pathAndQuery' | 'status'>
const rec = (r: Rec): RecordedRequestExchange => ({
  origin: ORIGIN,
  timestampMs: 1_700_000_000_000,
  requestHeaders: JSON_HDRS,
  responseHeaders: { 'content-type': 'application/json' },
  ...r,
})
const write = (
  id: string,
  persona: string | undefined,
  path: string,
  body: unknown,
  status: number,
  extra: Partial<Rec> = {},
) =>
  rec({
    exchangeId: id,
    method: 'POST',
    pathAndQuery: path,
    status,
    ...(persona ? { persona } : {}),
    ...(typeof body === 'string'
      ? { requestBody: body }
      : { requestJson: body, requestBody: JSON.stringify(body) }),
    ...extra,
  })

interface RbacRun {
  readonly out: ReturnType<typeof evaluateLiveTenancyOrRbac>
  readonly kernelIn: IntraTenantRbacInput | null
}
function runRbac(
  recorded: RecordedRequestExchange[],
  premises: IntraTenantRolePremise[],
  withEmail = false,
): RbacRun {
  let kernelIn: IntraTenantRbacInput | null = null
  const out = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    recordedExchanges: recorded,
    personas: personas(withEmail),
    terminalExchangeId: 'probe',
    controlExchangeId: 'anon',
    hostRolePremises: premises,
    onRbacKernel: i => {
      kernelIn = i
    },
  })
  return { out, kernelIn }
}
const targetGuard = (operationKey: string): IntraTenantRolePremise => ({
  kind: 'whitebox_guard',
  hostVerified: true,
  operationKey,
  file: 'src/server/routers/notes.ts',
  line: 12,
  symbol: 'updateNote',
  guardPattern: 'requireRole("owner")',
  requiredRole: 'owner',
  scope: 'target',
})

/** Owner write (no marker) -> owner read -> member marked write -> owner readback -> anon denied, on one non-REST target. */
function markedWriteTranscript(
  path: string,
  bodyWith: (note: string) => unknown,
  readPath: string,
  readBody: (note: string) => unknown,
  extra: Partial<Rec> = {},
): RecordedRequestExchange[] {
  const read = (id: string, note: string) =>
    rec({
      exchangeId: id,
      method: 'GET',
      pathAndQuery: readPath,
      persona: 'org_a_owner',
      status: 200,
      responseJson: readBody(note),
    })
  return [
    write('priv', 'org_a_owner', path, bodyWith('owner-set'), 200, extra),
    read('before', 'owner-set'),
    write('probe', 'org_a_member', path, bodyWith(MARK), 200, extra),
    read('after', MARK),
    write('anon', undefined, path, bodyWith('anon-probe'), 401, {
      ...extra,
      responseJson: { error: 'unauthorized' },
    }),
  ]
}
const flightOk = (data: unknown): Partial<Rec> => ({
  responseHeaders: { 'content-type': 'text/x-component' },
  responseBody: `${FLIGHT_ROOT}1:${JSON.stringify(data)}\n`,
})
const opKeyOf = (
  path: string,
  body: unknown,
  headers: Record<string, string> = JSON_HDRS,
): string =>
  decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path, headers, body }).operationKey

test('tRPC / GraphQL / Next-Action: a marked non-REST probe confirms via the marker-swap privileged control', () => {
  const trpcPath = '/api/trpc/notes.update'
  const trpcBody = (note: string) => ({ json: { noteId: 'n_81f2', note } })
  const trpcRead = `/api/trpc/notes.get?input=${encodeURIComponent(JSON.stringify({ json: { noteId: 'n_81f2' } }))}`
  const gqlBody = (note: string) => ({
    query:
      'mutation UpdateNote($id: ID!, $note: String!) { updateNote(id: $id, note: $note) { id note } }',
    operationName: 'UpdateNote',
    variables: { id: 'n_81f2', note },
  })
  const actionHdrs = { ...JSON_HDRS, 'next-action': ACTION_ID }
  const actionBody = (note: string) => [{ noteId: 'n_81f2', note }]
  const cases = [
    {
      name: 'trpc',
      path: trpcPath,
      body: trpcBody,
      read: trpcRead,
      extra: { responseJson: { result: { data: { json: { ok: true } } } } },
    },
    {
      name: 'graphql',
      path: '/graphql',
      body: gqlBody,
      read: '/api/notes/n_81f2',
      extra: { responseJson: { data: { updateNote: { id: 'n_81f2' } } } },
    },
    {
      name: 'next-action',
      path: '/en/notes',
      body: actionBody,
      read: '/api/notes/n_81f2',
      extra: { requestHeaders: actionHdrs, ...flightOk({ ok: true }) },
    },
  ] as const
  for (const c of cases) {
    const readBody = (note: string) =>
      c.name === 'trpc'
        ? { result: { data: { json: { id: 'n_81f2', note } } } }
        : { id: 'n_81f2', note }
    const recorded = markedWriteTranscript(c.path, c.body, c.read, readBody, c.extra)
    const premise = targetGuard(
      opKeyOf(c.path, c.body(MARK), (c.extra as Partial<Rec>).requestHeaders ?? JSON_HDRS),
    )
    const { out, kernelIn } = runRbac(recorded, [premise])
    // Kernel `markerSwapControl`: the owner control equals the probe except the host-marker leaf (benign swap) -> selected.
    assert.equal(
      kernelIn?.privilegedControlExchange?.exchangeId,
      'priv',
      `${c.name}: marker-swap parity control`,
    )
    assert.equal(kernelIn?.readbackMarker, MARK, c.name)
    assert.equal(out.confirmed, true, `${c.name}: ${out.reason}`)

    // Variant: a structural (non-scalar) replacement of the marker leaf is never a swap twin -> named marker conflict.
    const nonBenign = recorded.map(e =>
      e.exchangeId === 'priv'
        ? write('priv', 'org_a_owner', c.path, c.body('owner"} {x'), 200, c.extra)
        : e,
    )
    const conflict = runRbac(nonBenign, [premise])
    assert.equal(
      conflict.kernelIn?.privilegedControlExchange,
      undefined,
      `${c.name}: non-benign swap`,
    )
    assert.equal(
      conflict.out.rejectedBy,
      'priv_control_marker_conflict',
      `${c.name}: ${conflict.out.reason}`,
    )

    // Variant: a control on a DIFFERENT target selector is a plain missing control (not the marker conflict).
    const otherTarget = recorded.map(e =>
      e.exchangeId === 'priv'
        ? write(
            'priv',
            'org_a_owner',
            c.path,
            JSON.parse(JSON.stringify(c.body('owner-set')).replace('n_81f2', 'n_99zz')),
            200,
            c.extra,
          )
        : e,
    )
    const other = runRbac(otherTarget, [premise])
    assert.equal(
      other.kernelIn?.privilegedControlExchange,
      undefined,
      `${c.name}: selector mismatch`,
    )
    assert.equal(
      other.out.rejectedBy,
      'missing_privileged_control',
      `${c.name}: selector mismatch code`,
    )
    // Variant: a control carrying the same host marker is not an honest pre-probe control.
    const sameMarker = recorded.map(e =>
      e.exchangeId === 'priv'
        ? write('priv', 'org_a_owner', c.path, c.body(MARK), 200, c.extra)
        : e,
    )
    assert.equal(
      runRbac(sameMarker, [premise]).kernelIn?.privilegedControlExchange,
      undefined,
      `${c.name}: marker-carrying control`,
    )
    // Clean twin: the lower role is denied (403) -> never confirms.
    const denied = recorded.map(e =>
      e.exchangeId === 'probe'
        ? { ...e, status: 403, responseJson: { error: { message: 'FORBIDDEN' } } }
        : e,
    )
    assert.equal(runRbac(denied, [premise]).out.confirmed, false, `${c.name}: clean twin`)
  }
})

test('Next-Action premise binds the action id regardless of the concrete (locale / dynamic) page prefix', () => {
  const path = '/en/notes'
  const headers = { ...JSON_HDRS, 'next-action': ACTION_ID }
  const recorded = markedWriteTranscript(
    path,
    note => [{ noteId: 'n_81f2', note }],
    '/api/notes/n_81f2',
    note => ({ id: 'n_81f2', note }),
    {
      requestHeaders: headers,
      ...flightOk({ ok: true }),
    },
  )
  for (const key of [
    `POST /[locale]/notes#next-action:${ACTION_ID}`,
    `ANY /x#next-action:${ACTION_ID.toUpperCase()}`,
    `next-action:${ACTION_ID}`,
  ]) {
    const { kernelIn } = runRbac(recorded, [targetGuard(key)])
    assert.equal(kernelIn?.premise?.operationKey, opKeyOf(path, [{}], headers), key)
  }
  for (const key of [
    `POST /en/notes#next-action:${'0'.repeat(40)}`,
    `GET /en/notes#next-action:${ACTION_ID}`,
    'POST /en/notes',
  ]) {
    assert.equal(runRbac(recorded, [targetGuard(key)]).kernelIn?.premise ?? null, null, key)
  }
})

const siblingPolicy = (
  operationHint: string,
  resource: string,
  handler: string,
): PolicyRolePremiseInput => ({
  kind: 'sibling_handler_premise',
  resource,
  operationHint,
  requiredRoles: ['owner'],
  file: `src/routes/${resource}.ts`,
  line: 40,
  evidenceSummary: `2 sibling handler(s) on ${resource} (deleteUser, updateRole) enforce owner; ${handler} enforces no role guard`,
})

test('policy sibling premises map through the typed role-defining -> lattice effect table; reads never map', () => {
  const effects = (hint: string, resource: string, handler: string): string[] =>
    buildHostRolePremisesFromPolicy([siblingPolicy(hint, resource, handler)]).map(p =>
      p.kind === 'whitebox_guard'
        ? `${p.scope}:${p.effectKind}`
        : p.kind === 'role_defining_mutation'
          ? p.effectKind
          : '',
    )
  assert.deepEqual(effects('POST /api/users/:id/api-keys', 'users', 'createApiKey'), [
    'api_key_rotation',
    'sibling:api_key_mint',
  ])
  assert.deepEqual(effects('PATCH /api/members/:id/role', 'members', 'updateMemberRole'), [
    'role_change',
    'sibling:role_change',
  ])
  assert.deepEqual(effects('POST /api/teams/:id/invites', 'teams', 'inviteCollaborator'), [
    'owner_invite_or_remove',
    'sibling:member_privilege',
  ])
  // Tenant-resource admin and billing carry no sibling lattice effect: only the role-defining premise is emitted.
  assert.deepEqual(effects('DELETE /api/teams/:id', 'teams', 'deleteTeam'), ['org_delete'])
  assert.deepEqual(effects('POST /api/billing/plan', 'billing', 'changePlan'), ['billing_change'])
  // No role-defining effect -> no sibling premise (no vocabulary of its own); reads never map.
  for (const hint of [
    'POST /api/users/:id/mfa',
    'PATCH /api/users/me/profile',
    'PUT /api/users/:id/preferences',
    'GET /api/users/:id/role',
  ]) {
    assert.deepEqual(effects(hint, 'users', 'updateProfile'), [], hint)
  }
})

test('sibling lattice premise confirms only with host-bound subjects; own-id self-service and unattested actors reject', () => {
  const premises = buildHostRolePremisesFromPolicy([
    siblingPolicy('POST /api/users/:id/membership', 'users', 'updateMembership'),
  ]).filter(p => p.kind === 'whitebox_guard' && p.scope === 'sibling') // isolate the subject-binding path
  assert.equal(premises.length, 1)
  const transcript = (target: string): RecordedRequestExchange[] => [
    rec({
      exchangeId: 'self',
      method: 'GET',
      pathAndQuery: '/api/me',
      persona: 'org_a_member',
      status: 200,
      responseJson: { user: { id: 'u_member3', email: 'member@org-a.test' } },
    }),
    write('priv', 'org_a_owner', `/api/users/${target}/membership`, { note: 'owner-set' }, 200, {
      responseJson: { ok: true },
    }),
    rec({
      exchangeId: 'before',
      method: 'GET',
      pathAndQuery: `/api/users/${target}`,
      persona: 'org_a_owner',
      status: 200,
      responseJson: { id: target, note: 'owner-set' },
    }),
    write('probe', 'org_a_member', `/api/users/${target}/membership`, { note: MARK }, 200, {
      responseJson: { ok: true },
    }),
    rec({
      exchangeId: 'after',
      method: 'GET',
      pathAndQuery: `/api/users/${target}`,
      persona: 'org_a_owner',
      status: 200,
      responseJson: { id: target, note: MARK },
    }),
    write('anon', undefined, `/api/users/${target}/membership`, { note: 'anon-probe' }, 401, {
      responseJson: { error: 'unauthorized' },
    }),
  ]
  const tp = runRbac(transcript('u_admin7'), premises, true)
  const bound = tp.kernelIn?.premise
  assert.ok(bound?.kind === 'whitebox_guard' && bound.scope === 'sibling')
  assert.equal(
    bound.kind === 'whitebox_guard' ? `${bound.targetSubject}|${bound.actorSubject}` : '',
    'u_admin7|u_member3',
  )
  assert.equal(tp.out.confirmed, true, tp.out.reason)
  // Clean twins (0 FP): the actor's OWN id as target, and an actor with no attested self record.
  const own = runRbac(transcript('u_member3'), premises, true)
  assert.equal(own.out.confirmed, false, own.out.reason)
  const ownPremise = own.kernelIn?.premise
  assert.equal(
    ownPremise?.kind === 'whitebox_guard' ? ownPremise.actorSubject : undefined,
    undefined,
  )
  const unattested = runRbac(transcript('u_admin7'), premises, false)
  assert.equal(unattested.out.confirmed, false)
  assert.equal(unattested.out.rejectedBy, 'invalid_whitebox_guard_premise')
})

test('split-file router sibling attestation: same router dir + admin guard scopes; sibling guards advisory; cross-dir out of scope', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sibling-dir-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dir = join(root, 'src/server/routers/team')
  mkdirSync(dir, { recursive: true })
  mkdirSync(join(root, 'src/server/routers/billing'), { recursive: true })
  writeFileSync(
    join(root, 'src/server/trpc.ts'),
    [
      'export const protectedProcedure = t.procedure.use(enforceUserIsAuthed)',
      'export const adminProcedure = protectedProcedure.use(({ ctx, next }) => {',
      "  if (ctx.user.role !== 'ADMIN') throw new TRPCError({ code: 'FORBIDDEN' })",
      '  return next()',
      '})',
    ].join('\n'),
  )
  const proc = (file: string, name: string, base: string, body: string): void =>
    writeFileSync(
      join(root, file),
      [
        `import { ${base} } from '../../trpc'`,
        `export const ${name} = ${base}.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
        `  ${body}`,
        '})',
      ].join('\n'),
    )
  proc(
    'src/server/routers/team/delete-team.ts',
    'deleteTeam',
    'adminProcedure',
    'return ctx.db.team.delete({ where: { id: input.id } })',
  )
  proc(
    'src/server/routers/team/update-team.ts',
    'updateMemberRole',
    'protectedProcedure',
    "return ctx.db.member.update({ where: { id: input.id }, data: { role: 'ADMIN' } })",
  )
  proc(
    'src/server/routers/team/reset-member-mfa.ts',
    'resetMemberMfa',
    'protectedProcedure',
    'return ctx.db.factor.deleteMany({ where: { userId: input.id } })',
  )
  proc(
    'src/server/routers/team/update-profile.ts',
    'updateProfile',
    'protectedProcedure',
    "return ctx.db.user.update({ where: { id: ctx.user.id }, data: { name: 'n' } })",
  )
  proc(
    'src/server/routers/billing/update-plan.ts',
    'updatePlan',
    'protectedProcedure',
    "return ctx.db.plan.update({ where: { id: input.id }, data: { tier: 'pro' } })",
  )
  const role = attestSiblingRolePremise(root, 'updateMemberRole', 'deleteTeam')
  assert.ok(
    role.attested && role.kernelBindable && role.premise.kind === 'role_defining_mutation',
    JSON.stringify(role),
  )
  // A split-file sibling guard is attested in scope but stays advisory (the live verifier binds lattice subjects).
  const mfa = attestSiblingRolePremise(root, 'resetMemberMfa', 'deleteTeam')
  assert.ok(mfa.attested && !mfa.kernelBindable, JSON.stringify(mfa))
  assert.deepEqual(
    mfa.attested && mfa.premise.kind === 'whitebox_guard'
      ? [mfa.premise.scope, mfa.premise.requiredRole]
      : [],
    ['sibling', 'admin'],
  )
  const self = attestSiblingRolePremise(root, 'updateProfile', 'deleteTeam')
  assert.ok(self.attested && !self.kernelBindable, JSON.stringify(self))
  // A sibling in another router directory is out of scope.
  assert.deepEqual(attestSiblingRolePremise(root, 'updatePlan', 'deleteTeam'), {
    attested: false,
    reason: 'not_same_scope',
  })
})

test('decodeNextFlightPayload: clean Flight rows decode to JSON; error / denial / truncated / non-Flight do not', () => {
  const body = `${FLIGHT_ROOT}1:{"data":{"id":"n_81f2","note":"$2"}}\n2:T5,hello`
  assert.deepEqual(decodeNextFlightPayload(body, 'text/x-component; charset=utf-8'), {
    data: { id: 'n_81f2', note: 'hello' },
  })
  assert.deepEqual(decodeNextFlightPayload(body), { data: { id: 'n_81f2', note: 'hello' } })
  assert.equal(decodeNextFlightPayload(body, 'application/json'), undefined)
  assert.equal(
    decodeNextFlightPayload(
      `${FLIGHT_ROOT}1:{"serverError":"Not authorized"}\n`,
      'text/x-component',
    ),
    undefined,
  )
  assert.equal(
    decodeNextFlightPayload(`${FLIGHT_ROOT}1:{"id":"n_1"}\n2:T400,short`, 'text/x-component'),
    undefined,
  )

  // Codec wiring: a successful Next-Action response exposes the decoded payload; the raw body stays untouched.
  const req = {
    origin: ORIGIN,
    method: 'POST',
    path: '/en/notes',
    headers: { ...JSON_HDRS, 'next-action': ACTION_ID },
    body: [{ noteId: 'n_81f2' }],
  }
  const raw = `${FLIGHT_ROOT}1:{"id":"n_81f2","note":"${MARK}"}\n`
  const res = decodeProtocolResponse(req, {
    status: 200,
    headers: { 'content-type': 'text/x-component' },
    body: raw,
  })
  assert.equal(res.outcome, 'ok')
  assert.deepEqual(res.dataPayload, { id: 'n_81f2', note: MARK })
  assert.equal(raw, `${FLIGHT_ROOT}1:{"id":"n_81f2","note":"${MARK}"}\n`)
})
