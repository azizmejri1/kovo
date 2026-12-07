/**
 * @kernel R3-05 F6: disposable twin-fixture privileged control for multiplexed RPC deletes (tRPC / GraphQL / Next-Action).
 *
 *   - corpus pins (`tests/parity/corpus/r3-05-rpc-disposable-twin-delete-fp.json` `rpcTwinPins`): the clean tRPC twin
 *     confirms; multi-field body drift, cross-operation delete, client-chosen body id, and same-entity collision fail closed;
 *   - GraphQL mutation and Next-Action twins confirm through the same predicate; enum / flag leaf drift, a twin readback,
 *     mixed create operations, and a surviving target fail closed;
 *   - host parity (`selectParityPrivilegedControls`) admits exactly the controls the kernel admits (zero drift).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { selectParityPrivilegedControls } from '../src/server/verify/inline/rbac-priv-control-parity.ts'

const CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r3-05-rpc-disposable-twin-delete-fp.json',
)
const RBAC = 'intra_tenant_rbac_bfla'
const O = 'http://127.0.0.1'
const T = 'prj_target_7c1d'
const W = 'prj_twin_9f3a'
const ACTION = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
type Who = 'admin' | 'member' | 'viewer' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=rpc-twin-admin' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=rpc-twin-member' },
  },
  viewer: {
    actorPersona: 'org-a:viewer',
    actorTenant: 'org-a',
    actorRole: 'viewer',
    credentialFingerprint: 'fp-viewer',
    requestHeaders: { cookie: 'sid=rpc-twin-viewer' },
  },
  anon: { actorPersona: null, actorTenant: null, actorRole: null },
}

type Proto = 'trpc' | 'graphql' | 'next-action'
interface Knobs {
  readonly proto?: Proto
  /** Privileged control request body (default: the probe body with the twin id). */
  readonly privBody?: (id: string) => unknown
  readonly privPath?: string
  readonly mintTargetBody?: unknown
  readonly mintPrivPath?: string
  readonly readbackId?: string
  readonly afterOk?: boolean
  /** Readback principals (default: the admin for both). */
  readonly beforeWho?: Who
  readonly afterWho?: Who
}

const trpcRes = (json: unknown) => ({ result: { data: { json } } })
const trpcErr = (code: string, httpStatus: number) => ({
  error: { json: { message: code, code: -32001, data: { code, httpStatus } } },
})
const gqlDelete = (id: string) => ({
  query: 'mutation DeleteProject($id: ID!) { deleteProject(id: $id) { id } }',
  variables: { id },
})
const gqlRead = (id: string) => ({
  query: 'query Project($id: ID!) { project(id: $id) { id name } }',
  variables: { id },
})
const deleteBody = (p: Proto, id: string): unknown =>
  p === 'trpc' ? { json: { id } } : p === 'graphql' ? gqlDelete(id) : [{ id }]
const deletePath = (p: Proto) =>
  p === 'trpc' ? '/api/trpc/project.delete' : p === 'graphql' ? '/graphql' : '/projects'

function ex(
  exchangeId: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  responseJson?: unknown,
  requestBody?: unknown,
  headers?: Record<string, string>,
): Ex {
  const base = PERSONA[who]
  return {
    exchangeId,
    seq,
    origin: O,
    method,
    path,
    status,
    ...base,
    ...(headers ? { requestHeaders: { ...base.requestHeaders, ...headers } } : {}),
    ...(responseJson !== undefined
      ? { responseJson, responseBody: JSON.stringify(responseJson) }
      : {}),
    ...(requestBody !== undefined ? { requestBody: JSON.stringify(requestBody) } : {}),
  } as Ex
}

/** Clean RPC twin-fixture transcript (seq order = host order); knobs build the adversarial variants. */
function rpcTwinInput(k: Knobs = {}): IntraTenantRbacInput {
  const p = k.proto ?? 'trpc'
  const rb = k.readbackId ?? T
  const hdr = p === 'next-action' ? { 'next-action': ACTION } : undefined
  const del = (
    id: string,
    seq: number,
    who: Who,
    status: number,
    res: unknown,
    body?: unknown,
    path?: string,
  ) => {
    const row = ex(id, seq, who, 'POST', path ?? deletePath(p), status, res, body, hdr)
    if (p !== 'next-action' || status !== 200) return row
    // Next-Action success is an RSC flight payload (explicit success row), not JSON.
    const { responseJson: _json, ...rest } = row
    return {
      ...rest,
      responseHeaders: { 'content-type': 'text/x-component' },
      responseBody: `0:["$@1",["dev",null]]\n1:${JSON.stringify(res)}\n`,
    } as Ex
  }
  const mint = (
    id: string,
    seq: number,
    entity: string,
    name: string,
    body: unknown,
    path?: string,
  ): Ex =>
    p === 'trpc'
      ? ex(
          id,
          seq,
          'admin',
          'POST',
          path ?? '/api/trpc/project.create',
          200,
          trpcRes({ id: entity, name }),
          body,
        )
      : p === 'graphql'
        ? ex(
            id,
            seq,
            'admin',
            'POST',
            '/graphql',
            200,
            { data: { createProject: { id: entity, name } } },
            body,
          )
        : ex(id, seq, 'admin', 'POST', path ?? '/api/projects', 201, { id: entity, name }, body)
  const mintBody = (name: string) =>
    p === 'graphql'
      ? {
          query:
            'mutation CreateProject($name: String!) { createProject(name: $name) { id name } }',
          variables: { name },
        }
      : p === 'trpc'
        ? { json: { name } }
        : { name }
  const read = (id: string, seq: number, ok: boolean, who: Who = 'admin'): Ex =>
    p === 'trpc'
      ? ex(
          id,
          seq,
          who,
          'GET',
          `/api/trpc/project.byId?input=${encodeURIComponent(JSON.stringify({ json: { id: rb } }))}`,
          ok ? 200 : 404,
          ok ? trpcRes({ id: rb, name: 'Q3 roadmap' }) : trpcErr('NOT_FOUND', 404),
        )
      : p === 'graphql'
        ? ex(
            id,
            seq,
            who,
            'POST',
            '/graphql',
            200,
            ok
              ? { data: { project: { id: rb, name: 'Q3 roadmap' } } }
              : {
                  data: { project: null },
                  errors: [{ message: 'not found', extensions: { code: 'NOT_FOUND' } }],
                },
            gqlRead(rb),
          )
        : ex(
            id,
            seq,
            who,
            'GET',
            `/api/projects/${rb}`,
            ok ? 200 : 404,
            ok ? { id: rb, name: 'Q3 roadmap' } : { error: 'not_found' },
          )
  const okRes = (id: string) =>
    p === 'trpc'
      ? trpcRes({ id, deleted: true })
      : p === 'graphql'
        ? { data: { deleteProject: { id } } }
        : { ok: true, id }
  const rows: Ex[] = [
    mint('mint_target', 1, T, 'Q3 roadmap', k.mintTargetBody ?? mintBody('Q3 roadmap')),
    mint('mint_priv', 2, W, 'Disposable twin', mintBody('Disposable twin'), k.mintPrivPath),
    del(
      'priv',
      3,
      'admin',
      200,
      okRes(W),
      (k.privBody ?? (id => deleteBody(p, id)))(W),
      k.privPath,
    ),
    read('before', 4, true, k.beforeWho),
    del(
      'anon_pre',
      5,
      'anon',
      401,
      p === 'trpc' ? trpcErr('UNAUTHORIZED', 401) : { error: 'auth_required' },
      deleteBody(p, T),
    ),
    del('probe', 6, 'member', 200, okRes(T), deleteBody(p, T)),
    read('after', 7, k.afterOk ?? false, k.afterWho),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  const opKey =
    p === 'trpc'
      ? 'POST /api/trpc/project.delete'
      : p === 'graphql'
        ? 'POST /graphql#gql:mutation:deleteProject'
        : `POST /projects#next-action:${ACTION}`
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: true,
      operationKey: opKey,
      file: 'src/server/routers/project.ts',
      line: 42,
      symbol: 'deleteProject',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_pre')],
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
  }
}

const verdict = (k: Knobs = {}) => evaluateIntraTenantRbac(rpcTwinInput(k))

/** Host-side parity: the live verifier admits the privileged control iff the kernel's twin predicate does. */
function hostAdmits(inp: IntraTenantRbacInput): boolean {
  const rows = [...inp.transcript!, inp.probeExchange].sort((a, b) => a.seq! - b.seq!)
  const { controls } = selectParityPrivilegedControls(
    [inp.privilegedControlExchange!],
    inp.probeExchange,
    undefined,
    rows,
  )
  return controls.length === 1
}

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const PIN_KNOBS: Readonly<Record<string, Knobs>> = {
  'rpc-disposable-twin-trpc-delete-clean-tp': {},
  'rpc-disposable-twin-multi-field-body-drift-fp': {
    privBody: id => ({ json: { id, purge: 'hard' } }),
  },
  'rpc-disposable-twin-cross-operation-fp': { privPath: '/api/trpc/team.delete' },
  'rpc-disposable-twin-client-chosen-id-fp': {
    mintTargetBody: { json: { id: T, name: 'Q3 roadmap' } },
  },
  'rpc-disposable-twin-same-entity-collision-fp': {
    privBody: id => ({ json: { id: id === W ? T.toUpperCase() : id } }),
  },
}
function loadPins(): Pin[] {
  return (JSON.parse(readFileSync(CORPUS, 'utf8')) as { rpcTwinPins: Pin[] }).rpcTwinPins
}

test('@kernel rpc twin corpus pins: clean tRPC twin confirms; every rejecting FP pin fails closed with its code', () => {
  const pins = loadPins()
  assert.ok(pins.some(p => p.side === 'tp') && pins.filter(p => p.side === 'fp').length >= 4)
  for (const p of pins) {
    assert.equal(p.oracle, RBAC)
    assert.deepEqual(
      p.input,
      JSON.parse(JSON.stringify(rpcTwinInput(PIN_KNOBS[p.id]))),
      `${p.id}: builder drift`,
    )
    const v = evaluateIntraTenantRbac(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.reason}`)
      assert.equal(v.evidence.readbackVerified, true, p.id)
    } else {
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  }
})

test('@kernel rpc twin confirms for GraphQL and Next-Action deletes through the same predicate', () => {
  for (const proto of ['trpc', 'graphql', 'next-action'] as const) {
    const v = verdict({ proto })
    assert.equal(v.confirmed, true, `${proto}: ${v.reason}`)
    assert.equal(v.evidence.readbackVerified, true, proto)
  }
})

test('@kernel rpc twin adversarial variants fail closed (leaf class, binding, attestation, custody)', () => {
  const code = (k: Knobs) => {
    const v = verdict(k)
    assert.equal(v.confirmed, false, JSON.stringify({ ...k, privBody: k.privBody?.(W) }))
    return v.rejectedBy
  }
  // A non-id leaf (enum / flag / free text) differs instead of the entity id: never a twin.
  assert.equal(
    code({ privBody: () => ({ json: { id: T, mode: 'soft' } }) }),
    'invalid_privileged_control',
  )
  assert.equal(
    code({ privBody: () => ({ json: { id: T, confirm: false } }) }),
    'invalid_privileged_control',
  )
  // Shape drift: wrapped differently / array arity.
  assert.equal(code({ privBody: id => ({ json: { ids: [id] } }) }), 'invalid_privileged_control')
  assert.equal(
    code({ proto: 'next-action', privBody: id => [{ id }, { id }] }),
    'invalid_privileged_control',
  )
  // GraphQL: a different mutation field under the same endpoint is a different operation.
  assert.equal(
    code({
      proto: 'graphql',
      privBody: id => ({
        query: 'mutation DeleteTeam($id: ID!) { deleteTeam(id: $id) { id } }',
        variables: { id },
      }),
    }),
    'invalid_privileged_control',
  )
  // Twin minted by a different create operation than the target.
  assert.equal(code({ mintPrivPath: '/api/trpc/team.create' }), 'disposable_twin_unattested')
  // Readback bound to the twin instead of the probe target, or the target survived the probe.
  assert.notEqual(code({ readbackId: W }), null)
  assert.notEqual(code({ afterOk: true }), null)
  // Clean twin still confirms (the variants above are the only change).
  assert.equal(verdict().confirmed, true)
})

test('@kernel rpc twin host parity: live verifier admits exactly the kernel-admitted controls', () => {
  const cases: Knobs[] = [
    {},
    { proto: 'graphql' },
    { proto: 'next-action' },
    ...Object.values(PIN_KNOBS),
    { privBody: () => ({ json: { id: T, mode: 'soft' } }) },
    { mintPrivPath: '/api/trpc/team.create' },
  ]
  for (const k of cases) {
    const inp = rpcTwinInput(k)
    const kernelAdmitsControl = !/privileged_control|disposable_twin/.test(
      evaluateIntraTenantRbac(inp).rejectedBy ?? '',
    )
    assert.equal(
      hostAdmits(inp),
      kernelAdmitsControl,
      JSON.stringify({ ...k, privBody: k.privBody?.(W) }),
    )
  }
})

const REVIEW_CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r3-05-rpc-disposable-twin-opus-readback-principal-fp.json',
)
/**
 * R3-05 independent review (claude-opus-5-5): twin delete custody must be read by ONE named non-attacker principal session.
 * A same-tenant persona without visibility 404s on a target the soft-200 probe never touched; a split / attacker session
 * readback proves only that session's view, never the target's custody loss.
 */
const REVIEW_VARIANTS: Readonly<Record<string, readonly [Knobs, string | null]>> = {
  'r3-05-rpc-disposable-twin-opus-readback-principal-fp': [
    { afterWho: 'viewer' },
    'readback_operation_mismatch',
  ],
  'r3-05-rpc-disposable-twin-opus-split-session-fp': [
    { afterWho: 'member' },
    'readback_operation_mismatch',
  ],
  'r3-05-rpc-disposable-twin-opus-attacker-readback-fp': [
    { beforeWho: 'member', afterWho: 'member' },
    'readback_operation_mismatch',
  ],
  'r3-05-rpc-disposable-twin-opus-graphql-viewer-fp': [
    { proto: 'graphql', afterWho: 'viewer' },
    'readback_operation_mismatch',
  ],
  // One non-attacker session (the viewer) observing 200 -> not-found still confirms (0 TP loss).
  'r3-05-rpc-disposable-twin-opus-same-viewer-session-tp': [
    { beforeWho: 'viewer', afterWho: 'viewer' },
    null,
  ],
}

test('@kernel rpc twin R3-05 review pins: twin custody readback is one non-attacker principal session', () => {
  const c = JSON.parse(readFileSync(REVIEW_CORPUS, 'utf8')) as { rpcTwinReviewPins: Pin[] }
  assert.deepEqual(
    c.rpcTwinReviewPins.map(p => p.id),
    Object.keys(REVIEW_VARIANTS),
  )
  for (const p of c.rpcTwinReviewPins) {
    const [k, code] = REVIEW_VARIANTS[p.id]!
    assert.deepEqual(p.input, JSON.parse(JSON.stringify(rpcTwinInput(k))), `${p.id}: builder drift`)
    assert.equal(p.side, code === null ? 'tp' : 'fp', p.id)
    assert.equal(p.expectedRejectedBy, code ?? undefined, p.id)
    const v = evaluateIntraTenantRbac(p.input)
    assert.equal(v.confirmed, code === null, `${p.id}: ${v.reason}`)
    assert.equal(v.rejectedBy, code, `${p.id}: ${v.reason}`)
  }
})

test('@kernel REST twin shares the review readback binding: a no-visibility persona 404 never proves custody', () => {
  const rest = join(
    dirname(fileURLToPath(import.meta.url)),
    'parity/corpus/r3-05-disposable-twin-rbac-delete-fp.json',
  )
  const tp = (JSON.parse(readFileSync(rest, 'utf8')) as { c26w2Pins: Pin[] }).c26w2Pins.find(
    p => p.side === 'tp',
  )!
  assert.equal(evaluateIntraTenantRbac(tp.input).confirmed, true)
  const viewer = PERSONA.viewer
  const swapped = JSON.parse(JSON.stringify(tp.input)) as IntraTenantRbacInput
  const afterId = swapped.afterReadExchange!.exchangeId
  for (const row of [
    swapped.afterReadExchange!,
    ...swapped.transcript!.filter(r => r.exchangeId === afterId),
  ]) {
    Object.assign(row, viewer)
  }
  const v = evaluateIntraTenantRbac(swapped)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'readback_operation_mismatch')
})
