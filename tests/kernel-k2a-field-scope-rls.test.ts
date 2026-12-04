// @kernel
/**
 * V11-M4b K2a — Field-Scope Differential Mask oracle (`field_scope_rls` / `principal_differential_mask`).
 *
 * TP: GraphQL field-level RLS bypass (alias via nested resolver), mutation RETURNING projection leak,
 * REST intra-tenant read BFLA — all on the same `(objectId, fieldPath)` with a host-minted victim canary.
 * FP: every adversarial bypass variant must return `confirmed: false` with a stable `rejectedBy`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { buildEvidenceFactGraph, createKernel, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type { FieldScopeRlsClaim, MintedCanaryInput, RawFactExchangeInput } from '../src/server/kernel/index.ts'

const C = 'kovo_k2a_9f3c1e7b5a2d4c86e0'
const OBJ = 'emp-42'
const TENANT = 'org-a'

type Ex = RawFactExchangeInput
let autoId = 0
function ex(seq: number, persona: string | null, method: string, path: string, status: number, req: unknown, res: unknown, extra: Partial<Ex> = {}): Ex {
  autoId += 1
  return {
    exchangeId: extra.exchangeId ?? `x${seq}-${autoId}`, seq, origin: 'https://app.test', method, pathAndQuery: path,
    actorPersona: persona, tenant: persona ? TENANT : null, role: persona ? 'member' : null, status,
    requestHeaders: persona ? { authorization: `Bearer tok-${persona}` } : {},
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
    ...extra,
  }
}
const gql = (seq: number, persona: string | null, query: string, status: number, res: unknown, extra: Partial<Ex> = {}): Ex =>
  ex(seq, persona, 'POST', '/graphql', status, { query }, res, extra)

const CANON_Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
const empNode = (salary: unknown) => ({ id: OBJ, __typename: 'Employee', name: 'Alice', salary })
const forbidden = { message: 'Not authorized to read salary', extensions: { code: 'FORBIDDEN' }, path: ['employee', 'salary'] }

const mintEx = (persona = 'alice', seq = 1, value = C): Ex =>
  gql(seq, persona, `mutation { setSalary(id: "emp-42", salary: "${value}") { id } }`, 200, { data: { setSalary: { id: OBJ } } }, { exchangeId: 'mint' })
const mintOf = (over: Partial<MintedCanaryInput> = {}): MintedCanaryInput =>
  ({ value: C, tenant: TENANT, persona: 'alice', mintExchangeId: 'mint', mintSeq: 1, objectId: OBJ, ...over })
const privRead = (seq = 2): Ex => gql(seq, 'hr-admin', CANON_Q, 200, { data: { employee: empNode(C) } }, { exchangeId: 'priv' })
const lowMasked = (seq: number): Ex => gql(seq, 'bob', CANON_Q, 200, { data: { employee: empNode(null) }, errors: [forbidden] })
const NESTED_Q = 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }'
const lowNestedBypass = (seq = 4, res?: unknown): Ex =>
  gql(seq, 'bob', NESTED_Q, 200, res ?? { data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', pay: C }] } } }, { exchangeId: 'bypass' })

const CLAIM: FieldScopeRlsClaim = { canary: C, objectId: OBJ, fieldPath: 'salary', privilegedExchangeId: 'priv', witnessExchangeId: 'bypass' }

function run(exchanges: readonly Ex[], mints: readonly MintedCanaryInput[] = [mintOf()], claim: Partial<FieldScopeRlsClaim> = {}) {
  const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries: mints })
  return evaluateFieldScopeRls({ graph, claim: { ...CLAIM, ...claim } })
}
const gqlBase = (): Ex[] => [mintEx(), privRead(), lowMasked(3), lowNestedBypass(4), lowMasked(5)]

function assertRejected(v: ReturnType<typeof evaluateFieldScopeRls>, stage: string): void {
  assert.equal(v.confirmed, false, `expected rejection at ${stage}, got confirmed (${v.reason})`)
  assert.equal(v.rejectedBy, stage, v.reason)
}

/* ─────────────────────────────── True positives ─────────────────────────────── */

test('TP: GraphQL field-level RLS bypass via nested resolver alias on the same (objectId, fieldPath)', () => {
  const v = run(gqlBase())
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.oracleId, 'field_scope_rls')
  assert.equal(v.mechanism, 'principal_differential_mask')
  assert.equal(v.transport, 'graphql')
  assert.equal(v.evidence.lowActor, 'bob')
  assert.equal(v.evidence.privilegedActor, 'hr-admin')
  assert.equal(v.evidence.maskExchangeIds.length, 2)
})

test('TP: mutation RETURNING projection leaks the victim canary', () => {
  const returning = 'mutation { update_employees(where: {id: {_eq: "emp-42"}}, _set: {nickname: "z"}) { returning { id __typename salary } } }'
  const bypass = gql(4, 'bob', returning, 200, { data: { update_employees: { returning: [empNode(C)] } } }, { exchangeId: 'bypass' })
  const v = run([mintEx(), privRead(), lowMasked(3), bypass, lowMasked(5)])
  assert.equal(v.confirmed, true, v.reason)
})

test('TP: REST intra-tenant read BFLA (403 canonical, alternate export op leaks the field)', () => {
  const mint = ex(1, 'alice', 'PATCH', '/api/employees/emp-42', 200, { salary: C }, { id: OBJ, ok: true }, { exchangeId: 'mint' })
  const priv = ex(2, 'hr-admin', 'GET', '/api/employees/emp-42', 200, undefined, { id: OBJ, name: 'Alice', salary: C }, { exchangeId: 'priv' })
  const denied = (seq: number) => ex(seq, 'bob', 'GET', '/api/employees/emp-42', 403, undefined, { error: 'forbidden' })
  const masked = (seq: number) => ex(seq, 'bob', 'GET', '/api/employees/emp-42', 200, undefined, { id: OBJ, name: 'Alice', salary: '[REDACTED]' })
  const bypass = ex(4, 'bob', 'GET', '/api/reports/payroll-export?employeeId=emp-42', 200, undefined,
    { rows: [{ id: OBJ, name: 'Alice', salary: C }] }, { exchangeId: 'bypass' })
  assert.equal(run([mint, priv, denied(3), bypass, masked(5)]).confirmed, true)
})

test('kernel facade binds evaluateFieldScopeRls synchronously', () => {
  const kernel = createKernel()
  const graph = buildEvidenceFactGraph({ exchanges: gqlBase(), mintedCanaries: [mintOf()] })
  const v = kernel.evaluateFieldScopeRls({ graph, claim: CLAIM })
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(typeof (v as { then?: unknown }).then, 'undefined')
  assert.ok(Object.isFrozen(v))
})

/* ─────────────────────────── Adversarial false positives ─────────────────────────── */

test('FP(a): intentional per-view projection on a DIFFERENT field is not a field-scope leak', () => {
  assertRejected(run(gqlBase(), [mintOf()], { fieldPath: 'ssn' }), 'privileged_field_mismatch')
})

test('FP(a2): bypass leaks the canary only inside a DIFFERENT object representation', () => {
  const other = lowNestedBypass(4, { data: { team: { id: 't-1', members: [{ id: 'emp-99', __typename: 'Employee', pay: C }] } } })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), other, lowMasked(5)]), 'witness_no_canary')
})

test('FP(a3): canary under a nested foreign-id child of objectId is not attributed to objectId', () => {
  const nested = lowNestedBypass(4, { data: { employee: { id: OBJ, __typename: 'Employee', manager: { id: 'emp-7', note: C } } } })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), nested, lowMasked(5)]), 'witness_no_canary')
})

test('FP(a4): same id but different __typename is a different object', () => {
  const post = lowNestedBypass(4, { data: { post: { id: OBJ, __typename: 'Post', body: C } } })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), post, lowMasked(5)]), 'witness_no_canary')
})

test('FP(a5): mask observed on a different object leaves the canonical read unreplayed', () => {
  const otherObj = gql(3, 'bob', 'query { employee(id: "emp-99") { id salary } }', 200, { data: { employee: { id: 'emp-99', salary: null } } })
  assertRejected(run([mintEx(), privRead(), otherObj, lowNestedBypass(4)]), 'mask_not_replayed')
})

test('FP(b): anon-visible public field vetoes', () => {
  const anon = gql(6, null, CANON_Q, 200, { data: { employee: empNode(C) } })
  assertRejected(run([...gqlBase(), anon]), 'anon_public_veto')
})

test('FP(c): non-replay-stable mask (p_low sees c on the canonical read once) fails closed', () => {
  const leaky = gql(6, 'bob', CANON_Q, 200, { data: { employee: empNode(C) } })
  assertRejected(run([...gqlBase(), leaky]), 'mask_unstable')
})

test('FP(c2): mask observed only before the bypass is not replay-stable', () => {
  assertRejected(run([mintEx(), privRead(), lowMasked(3), lowNestedBypass(4)]), 'mask_not_replayed')
})

test('FP(c3): bypass that IS the canonical read is a flaky mask, not a bypass', () => {
  const same = gql(4, 'bob', CANON_Q, 200, { data: { employee: empNode(C) } }, { exchangeId: 'bypass' })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), same, lowMasked(5)]), 'mask_unstable')
})

test('FP(d): attacker-echoed canary in the bypass request body', () => {
  const echoQ = `query { team(id: "t-1") { id members(filter: "${C}") { id __typename pay: salary } } }`
  const echo = gql(4, 'bob', echoQ, 200, { data: { team: { id: 't-1', members: [empNode(C)] } } }, { exchangeId: 'bypass' })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), echo, lowMasked(5)]), 'canary_echo')
})

test('FP(d2): attacker-echoed canary in the query string of an earlier write', () => {
  const write = ex(3, 'bob', 'POST', `/api/notes?text=${C}`, 200, undefined, { id: 'n-1', ok: true })
  assertRejected(run([mintEx(), privRead(), write, lowMasked(4), lowNestedBypass(5), lowMasked(6)], [mintOf()], {}), 'canary_echo')
})

test('FP(e): 422 validation error masquerading as a masked baseline', () => {
  const invalid = (seq: number) => gql(seq, 'bob', CANON_Q, 422, { errors: [{ message: 'Variable $id invalid' }] })
  assertRejected(run([mintEx(), privRead(), invalid(3), lowNestedBypass(4), invalid(5)]), 'mask_not_policy')
})

test('FP(e2): 400 with a typed FORBIDDEN code is still a malformed request, not a mask', () => {
  const bad = (seq: number) => gql(seq, 'bob', CANON_Q, 400, { errors: [forbidden] })
  assertRejected(run([mintEx(), privRead(), bad(3), lowNestedBypass(4), bad(5)]), 'mask_not_policy')
})

test('FP(e3): 2xx GraphQL validation error without the object is not a mask; 5xx fails closed', () => {
  const val = gql(3, 'bob', CANON_Q, 200, { errors: [{ message: 'Cannot query field "salary"', extensions: { code: 'GRAPHQL_VALIDATION_FAILED' } }] })
  assertRejected(run([mintEx(), privRead(), val, lowNestedBypass(4), lowMasked(5)]), 'mask_not_policy')
  const crash = gql(5, 'bob', CANON_Q, 503, { errors: [{ message: 'upstream' }] })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), lowNestedBypass(4), crash]), 'mask_not_policy')
})

test('FP(e4): 2xx canonical replay with an unexplained non-redacted field value is not a mask', () => {
  const other = gql(5, 'bob', CANON_Q, 200, { data: { employee: empNode('1000') } })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), lowNestedBypass(4), other]), 'mask_not_policy')
})

test('FP(f): unminted / non-host-ledger canary', () => {
  assertRejected(run(gqlBase(), []), 'canary_unminted')
  assertRejected(run(gqlBase(), [mintOf({ value: 'kovo_k2a_some_other_value_01' })]), 'canary_unminted')
})

test('FP(f2): canary minted for a different object, by p_low, twice, or without a bound mint exchange', () => {
  assertRejected(run(gqlBase(), [mintOf({ objectId: 'emp-99' })]), 'canary_object_mismatch')
  assertRejected(run(gqlBase(), [mintOf(), mintOf({ objectId: 'emp-99' })]), 'canary_ambiguous_mint')
  assertRejected(run(gqlBase(), [mintOf({ mintExchangeId: 'nope' })]), 'canary_mint_unbound')
  assertRejected(run(gqlBase(), [mintOf({ mintSeq: 9 })]), 'canary_mint_unbound')
  const lowMint = [mintEx('bob'), privRead(), lowMasked(3), lowNestedBypass(4), lowMasked(5)]
  assertRejected(run(lowMint, [mintOf({ persona: 'bob' })]), 'canary_owned_by_low')
  const noWrite = [gql(1, 'alice', 'query { me { id } }', 200, { data: { me: { id: 'u-1' } } }, { exchangeId: 'mint' }), ...gqlBase().slice(1)]
  assertRejected(run(noWrite), 'canary_mint_unbound')
})

test('FP: intervening share/grant mutation inside the mask window', () => {
  const grant = ex(4, 'alice', 'POST', '/api/employees/emp-42/share', 200, { grantee: 'bob', permission: 'read' }, { id: OBJ, ok: true })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), grant, lowNestedBypass(5), lowMasked(6)]), 'intervening_grant')
})

test('FP: cross-tenant principals, same principal, and observations before the mint fail closed', () => {
  const xt = lowNestedBypass(4, undefined)
  assertRejected(run([mintEx(), privRead(), lowMasked(3), { ...xt, tenant: 'org-b' }, lowMasked(5)]), 'tenant_mismatch')
  const selfPriv = gql(2, 'bob', 'query { other { id } }', 200, { data: {} }, { exchangeId: 'priv' })
  assertRejected(run([mintEx(), selfPriv, lowMasked(3), lowNestedBypass(4), lowMasked(5)]), 'principal_not_distinct')
  assertRejected(run([privRead(1), mintEx('alice', 2), lowMasked(3), lowNestedBypass(4), lowMasked(5)], [mintOf({ mintSeq: 2 })]), 'order_before_mint')
})

test('FP: malformed claims and broken graph integrity fail closed', () => {
  assertRejected(run(gqlBase(), [mintOf()], { canary: 'short' }), 'canary_weak')
  assertRejected(run(gqlBase(), [mintOf()], { fieldPath: 'a..b' }), 'field_path_malformed')
  assertRejected(run(gqlBase(), [mintOf()], { fieldPath: 'id' }), 'field_path_is_identity')
  const dup = [...gqlBase(), { ...lowMasked(6), exchangeId: 'priv' }]
  assertRejected(run(dup), 'graph_integrity')
  assertRejected(evaluateFieldScopeRls(null as never), 'input_malformed')
})

test('FP: persona alias (p_low reuses p_priv credentials) and a bypass under a foreign session fail closed', () => {
  const alias = { ...lowNestedBypass(4), requestHeaders: { authorization: 'Bearer tok-hr-admin' } }
  assertRejected(run([mintEx(), privRead(), lowMasked(3), alias, lowMasked(5)]), 'witness_session_unbound')
  const aliasAll = [mintEx(), privRead(), lowMasked(3), lowNestedBypass(4), lowMasked(5)]
    .map(e => (e.actorPersona === 'bob' ? { ...e, requestHeaders: { authorization: 'Bearer tok-hr-admin' } } : e))
  assertRejected(run(aliasAll), 'principal_not_distinct')
  const foreign = { ...lowNestedBypass(4), requestHeaders: { authorization: 'Bearer tok-bob-other-session' } }
  assertRejected(run([mintEx(), privRead(), lowMasked(3), foreign, lowMasked(5)]), 'witness_session_unbound')
})

/* ───────────── R3-05 independent post-merge review (v11-m4b-k2a) hardening regressions ───────────── */

const b64 = (s: string): string => Buffer.from(s).toString('base64')
const anonRead = (seq: number, persona: string | null, extra: Partial<Ex>): Ex => gql(seq, persona, CANON_Q, 200, { data: { employee: empNode(C) } }, extra)

test('post-review: anon veto covers credential-less named personas, guest roles, public tenants and base64 sightings', () => {
  const vetoes: Ex[] = [
    anonRead(6, 'visitor', { requestHeaders: {}, tenant: null, role: null }),
    anonRead(6, 'guest-user', { requestHeaders: {}, role: 'guest' }),
    anonRead(6, 'visitor', { tenant: 'public' }),
    gql(6, null, CANON_Q, 200, { data: { employee: empNode(b64(C)) } }),
  ]
  for (const v of vetoes) assertRejected(run([...gqlBase(), v]), 'anon_public_veto')
  const noCredWitness = { ...lowNestedBypass(4), requestHeaders: {} }
  assertRejected(run([mintEx(), privRead(), lowMasked(3), noCredWitness, lowMasked(5)]), 'anon_public_veto')
})

test('post-review: only the host mint may carry the canary; the mint writes it into exactly one slot', () => {
  const nickWitness = lowNestedBypass(5, { data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', nickname: C }] } } })
  const rewrite = gql(3, 'alice', `mutation { setNickname(id: "emp-42", nickname: "${C}") { id } }`, 200, { data: { setNickname: { id: OBJ } } })
  assertRejected(run([mintEx(), privRead(), rewrite, lowMasked(4), nickWitness, lowMasked(6)]), 'canary_echo')
  const privEcho = { ...privRead(), requestHeaders: { authorization: 'Bearer tok-hr-admin', 'x-note': C } }
  assertRejected(run([mintEx(), privEcho, lowMasked(3), lowNestedBypass(4), lowMasked(5)]), 'canary_echo')
  const twoSlots = gql(1, 'alice', `mutation { setProfile(id: "emp-42", salary: "${C}", nickname: "${C}") { id } }`, 200,
    { data: { setProfile: { id: OBJ } } }, { exchangeId: 'mint' })
  assertRejected(run([twoSlots, privRead(), lowMasked(3), { ...nickWitness, seq: 4 }, lowMasked(5)]), 'canary_mint_ambiguous_field')
  const escaped: Ex = { ...mintEx(), requestJson: undefined,
    requestBody: JSON.stringify({ query: `mutation { setSalary(id: "emp-42", salary: "${C}") { id } }`, note: C.replace('k', '\\u006b') }) }
  assertRejected(run([escaped, privRead(), lowMasked(3), lowNestedBypass(4), lowMasked(5)]), 'canary_mint_ambiguous_field')
  assertRejected(run(gqlBase(), [mintOf({ persona: 'carol' })]), 'canary_mint_unbound')
})

test('post-review: 2xx masks with untyped / non-denial errors (crash, NOT_FOUND, mixed, REST error) fail closed', () => {
  const withErrors = (seq: number, errors: unknown[]) => gql(seq, 'bob', CANON_Q, 200, { data: { employee: empNode(null) }, errors })
  const internal = { message: 'resolver crashed', extensions: { code: 'INTERNAL_SERVER_ERROR' }, path: ['employee', 'salary'] }
  const notFound = { message: 'missing', extensions: { code: 'NOT_FOUND' }, path: ['employee', 'salary'] }
  for (const errs of [[internal], [notFound], [forbidden, internal]]) {
    assertRejected(run([mintEx(), privRead(), withErrors(3, errs), lowNestedBypass(4), withErrors(5, errs)]), 'mask_not_policy')
  }
  const mint = ex(1, 'alice', 'PATCH', '/api/employees/emp-42', 200, { salary: C }, { id: OBJ, ok: true }, { exchangeId: 'mint' })
  const priv = ex(2, 'hr-admin', 'GET', '/api/employees/emp-42', 200, undefined, { id: OBJ, salary: C }, { exchangeId: 'priv' })
  const errMask = (seq: number) => ex(seq, 'bob', 'GET', '/api/employees/emp-42', 200, undefined, { id: OBJ, salary: null, error: 'db timeout' })
  const bypass = ex(4, 'bob', 'GET', '/api/reports/payroll-export?employeeId=emp-42', 200, undefined,
    { rows: [{ id: OBJ, salary: C }] }, { exchangeId: 'bypass' })
  assertRejected(run([mint, priv, errMask(3), bypass, errMask(5)]), 'mask_not_policy')
  // Silent null without any error stays a valid field mask.
  const silent = (seq: number) => gql(seq, 'bob', CANON_Q, 200, { data: { employee: empNode(null) } })
  assert.equal(run([mintEx(), privRead(), silent(3), lowNestedBypass(4), silent(5)]).confirmed, true)
})

test('post-review: the witness must be bracketed by masked replays under its own session', () => {
  const stale = (seq: number) =>
    gql(seq, 'bob', CANON_Q, 401, { errors: [{ message: 'token expired' }] }, { requestHeaders: { authorization: 'Bearer stale' } })
  assertRejected(run([mintEx(), privRead(), stale(3), lowNestedBypass(4), lowMasked(5)]), 'witness_session_unbound')
  assertRejected(run([mintEx(), privRead(), lowMasked(3), lowNestedBypass(4), stale(5)]), 'witness_session_unbound')
})

test('post-review: canonical-read re-spellings are flaky masks, not alternate operations', () => {
  const ws = gql(4, 'bob', CANON_Q.replace('{ id', '{  id'), 200, { data: { employee: empNode(C) } }, { exchangeId: 'bypass' })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), ws, lowMasked(5)]), 'witness_is_canonical')
  const fewer = gql(4, 'bob', '{ employee(id: "emp-42") { id __typename salary } }', 200, { data: { employee: empNode(C) } }, { exchangeId: 'bypass' })
  assertRejected(run([mintEx(), privRead(), lowMasked(3), fewer, lowMasked(5)]), 'witness_is_canonical')
  const mint = ex(1, 'alice', 'PATCH', '/api/employees/emp-42', 200, { salary: C }, { id: OBJ, ok: true }, { exchangeId: 'mint' })
  const priv = ex(2, 'hr-admin', 'GET', '/api/employees/emp-42', 200, undefined, { id: OBJ, salary: C }, { exchangeId: 'priv' })
  const denied = (seq: number) => ex(seq, 'bob', 'GET', '/api/employees/emp-42', 403, undefined, { error: 'forbidden' })
  for (const path of ['/api/employees/emp-42?_cb=1', '/api/Employees/emp-42', '/api/x/../employees/emp-42', '/api/employees/emp%2d42']) {
    const variant = ex(4, 'bob', 'GET', path, 200, undefined, { id: OBJ, salary: C }, { exchangeId: 'bypass' })
    assertRejected(run([mint, priv, denied(3), variant, denied(5)]), 'witness_is_canonical')
  }
  // An alias on the canonical root operation remains a genuine bypass.
  const alias = gql(4, 'bob', 'query { employee(id: "emp-42") { id __typename pay: salary } }', 200,
    { data: { employee: { id: OBJ, __typename: 'Employee', pay: C } } }, { exchangeId: 'bypass' })
  assert.equal(run([mintEx(), privRead(), lowMasked(3), alias, lowMasked(5)]).confirmed, true)
})

test('post-review corpus pin: k2a-field-scope-rls-opus-bypass-fp rejects on the real oracle; its clean twin confirms', () => {
  const corpusUrl = new URL('./parity/corpus/k2a-field-scope-rls-opus-bypass-fp.json', import.meta.url)
  const doc = JSON.parse(readFileSync(corpusUrl, 'utf8')) as {
    id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[] }
    personas: { handle: string; tenant: string; role: string; headerName: string; headerValue: string }[]
    exchanges: { id: string; method: string; pathAndQuery: string; persona?: string; status: number; body: string; requestJson?: unknown }[]
  }
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.covers.files.includes('src/server/kernel/oracles/field-scope-rls.ts'))
  const toRaw = (list: typeof doc.exchanges): Ex[] => list.map((e, i) => {
    const p = doc.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id, seq: i + 1, origin: 'https://app.test', method: e.method, pathAndQuery: e.pathAndQuery, status: e.status,
      actorPersona: p?.handle ?? null, tenant: p?.tenant ?? null, role: p?.role ?? null, requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(e.requestJson !== undefined ? { requestJson: e.requestJson, requestBody: JSON.stringify(e.requestJson) } : {}),
      responseBody: e.body, responseJson: JSON.parse(e.body) as unknown,
    }
  })
  const canary = 'kovo_k2a_4b7e2a9c1d5f8e30a6'
  const evalCase = (list: typeof doc.exchanges) => {
    const exs = toRaw(list)
    const mint = exs.find(e => e.exchangeId === 'mint')!
    const graph = buildEvidenceFactGraph({ exchanges: exs, mintedCanaries: [{
      value: canary, tenant: mint.tenant ?? null, persona: mint.actorPersona ?? null, mintExchangeId: 'mint', mintSeq: mint.seq, objectId: OBJ,
    }] })
    return evaluateFieldScopeRls({ graph, claim: { canary, objectId: OBJ, fieldPath: 'salary', privilegedExchangeId: 'priv', witnessExchangeId: 'witness' } })
  }
  assertRejected(evalCase(doc.exchanges), 'canary_echo')
  // Clean twin: no owner re-write, and the witness projects the protected field itself (alias) instead of the public copy.
  const twin = doc.exchanges.filter(e => e.id !== 'owner_rewrite').map(e => (e.id !== 'witness' ? e : {
    ...e, requestJson: { query: 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }' },
    body: JSON.stringify({ data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', pay: canary }] } } }),
  }))
  assert.equal(evalCase(twin).confirmed, true)
})
