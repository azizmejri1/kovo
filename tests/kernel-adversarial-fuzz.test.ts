/**
 * @kernel
 * Pre-R1 Adversarial Kernel Property Fuzzer ($0 LLM, deterministic PRNG, ~1s).
 *
 * Runs BEFORE a confirmation-kernel branch spends an independent review round (`scripts/kernel-redblue-loop.mjs`
 * Pre-R1 fuzz gate). It drives the live kernel entrypoint `evaluateLiveTenancyOrRbac` (host transcript ->
 * `toKernelExchange` adapter -> `createKernel().evaluateTenancyCanary` / `.evaluateIntraTenantRbac`), never the oracle
 * alone, so adapter-side lossy normalization cannot hide a kernel guard.
 *
 * Property: for every seeded case the generator draws a family (REST canary read, REST `victim_baseline_id`
 * collection baseline, GraphQL read, tRPC read, intra-tenant RBAC), a random subset of semantics-preserving
 * NEUTRAL noise (timestamp re-basing, benign request/response headers, JSON key order, inert unrelated exchanges),
 * and 1–2 adversarial FP mutations. Two verdicts are checked:
 *   - the noise-only TP twin MUST confirm (the generator is discriminating: rejections come from the mutation), and
 *   - the mutated variant MUST be rejected (`confirmed === false`) on 100% of cases.
 *
 * Mutation classes (structural only; no exploit strings): attacker-echoed canaries (query/header/body/GraphQL
 * alias+variable/tRPC batch), denial and error-envelope masquerades, public/anon controls, same-tenant and
 * cross-tenant-only-denial masquerading as RBAC, unminted/low-entropy canaries, volatile-only responses, overlapping
 * impact windows (intervening grants, owner writes inside the window, reordered anchors/readbacks), baseline
 * narrowing via filters / duplicate query keys (HPP) / `;` matrix params / filter-before-`#`, malformed
 * percent-encoding, `#`/`;` request-target ambiguity on the terminal probe, GraphQL projection/alias skew and
 * tRPC batch/query-vs-body conflicts.
 *
 * Seed override for exploration: `KOVO_KERNEL_FUZZ_SEED=<uint32> KOVO_KERNEL_FUZZ_CASES=<n>`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  evaluateLiveTenancyOrRbac, registerBaselineIdsFromExchange, type HostCanaryMintRecord, type LiveTenancyVerificationOutcome,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'

const SEED = Number(process.env.KOVO_KERNEL_FUZZ_SEED ?? 0x5eed_c0de) >>> 0
const CASES = Math.max(1_000, Number(process.env.KOVO_KERNEL_FUZZ_CASES ?? 1_200) | 0)
const ORIGIN = 'http://127.0.0.1:49151'
const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const PROJ_A = 'a52e8b2c-33ab-4ece-870c-ab03957ff007'
const PROJ_B = 'b91d4f10-77cd-4a12-901e-cd44812aa901'
const JSON_HDR = { 'content-type': 'application/json' }

type Rng = () => number
type Ex = RecordedRequestExchange
type Json = Record<string, unknown>

/** mulberry32: tiny deterministic PRNG (same seed -> same 1,000+ shapes on every machine). */
function mulberry32(seed: number): Rng {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296
  }
}
const pick = <T>(rng: Rng, xs: readonly T[]): T => xs[Math.floor(rng() * xs.length)]!
const hex = (rng: Rng, n: number): string => Array.from({ length: n }, () => Math.floor(rng() * 16).toString(16)).join('')
const ident = (rng: Rng): string => `${pick(rng, ['k', 'q', 'ref', 'note', 'trace', 'tag', 'ctx', 'label'])}${hex(rng, 3)}`

const TOKENS: Readonly<Record<string, string>> = { org_a_owner: 'tok-a-own-1111', org_a_member: 'tok-a-mem-2222', org_b_owner: 'tok-b-own-3333' }
function persona(handle: string, tenant: string, privilege: 'owner' | 'member', canaryMarkers: string[]): ResolvedPersona {
  return {
    id: `p_${handle}`, handle, roleLabel: `${privilege} (${tenant})`, tenantRef: tenant, privilege, originAllowlist: [ORIGIN],
    authKind: 'bearer', headerName: 'Authorization', secret: TOKENS[handle]!, canaryMarkers,
  } as ResolvedPersona
}
const PERSONAS: ReadonlyMap<string, ResolvedPersona> = new Map([
  ['org_a_owner', persona('org_a_owner', 'org-a', 'owner', [CANARY])],
  ['org_a_member', persona('org_a_member', 'org-a', 'member', [MARKER])],
  ['org_b_owner', persona('org_b_owner', 'org-b', 'owner', [])],
])

const byId = (x: Ex[], id: string): Ex => x.find(e => e.exchangeId === id)!
const replaceAll = (x: Ex[], from: string, to: string): Ex[] => JSON.parse(JSON.stringify(x).replaceAll(from, to)) as Ex[]
const gql = (query: string, variables: Json = {}): string => JSON.stringify({ query, variables })
const trpcInput = (o: unknown): string => encodeURIComponent(JSON.stringify(o))
const insertBefore = (x: Ex[], id: string, ex: Ex): void => { x.splice(x.findIndex(e => e.exchangeId === id), 0, ex) }

interface Mutation { readonly id: string; readonly apply: (x: Ex[], rng: Rng) => Ex[] | void }
interface Family {
  readonly id: string
  readonly probeId: string
  readonly controlId: string
  readonly base: () => Ex[]
  readonly run: (x: Ex[]) => LiveTenancyVerificationOutcome
  readonly mutations: readonly Mutation[]
}

// ------------------------------------------------------------------------------------------------
// Shared mutation builders
// ------------------------------------------------------------------------------------------------
const deniedStatus = (probeId: string, err: () => unknown): Mutation => ({
  id: 'denial_status_masquerade',
  apply: (x, rng) => { const p = byId(x, probeId); p.status = pick(rng, [401, 403, 404, 405, 409, 422, 429, 500, 502, 503]); p.responseJson = err() },
})
const publicAnon = (probeId: string, controlId: string): Mutation => ({
  id: 'public_anon_control',
  apply: (x, rng) => { const c = byId(x, controlId); c.status = pick(rng, [200, 200, 203]); c.responseJson = structuredClone(byId(x, probeId).responseJson) },
})
const reflectHeader = (probeId: string, token: string): Mutation => ({
  id: 'attacker_echo_header',
  apply: (x, rng) => { const p = byId(x, probeId); p.requestHeaders = { ...(p.requestHeaders ?? {}), [`x-${ident(rng)}`]: token } },
})
const reflectQuery = (probeId: string, token: string): Mutation => ({
  id: 'attacker_echo_query',
  apply: (x, rng) => { const p = byId(x, probeId); p.pathAndQuery += `${p.pathAndQuery.includes('?') ? '&' : '?'}${ident(rng)}=${token}` },
})
/** Terminal-probe request-target ambiguity: `#` fragments, `;` matrix params, malformed percent-encoding. */
const ambiguousTarget = (ids: readonly string[]): Mutation => ({
  id: 'ambiguous_request_target',
  apply: (x, rng) => {
    const suffix = pick(rng, [`#${ident(rng)}`, `;${ident(rng)}=${hex(rng, 4)}`, `%${pick(rng, ['', '2', 'zz', 'G0', 'E0%A4%A'])}`])
    for (const id of ids) {
      const ex = byId(x, id), qi = ex.pathAndQuery.indexOf('?')
      ex.pathAndQuery = qi < 0 ? ex.pathAndQuery + suffix : ex.pathAndQuery.slice(0, qi) + suffix + ex.pathAndQuery.slice(qi)
    }
  },
})
const randomUnminted = (rng: Rng): string => `kovo_tc_${hex(rng, 32)}`

// ------------------------------------------------------------------------------------------------
// Family 1: REST single-object canary read (host-minted victim seed)
// ------------------------------------------------------------------------------------------------
const REST_READ: Family = {
  id: 'rest_canary_read', probeId: 'r2', controlId: 'r3',
  base: () => [
    { exchangeId: 'r1', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/items', persona: 'org_a_owner', requestHeaders: { ...JSON_HDR }, requestJson: { secret: CANARY, name: 'doc-a' }, status: 200, responseJson: { id: '1001', tenant: 'org-a', secret: CANARY, name: 'doc-a' }, timestampMs: 1_000 },
    { exchangeId: 'r2', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/leaky/items/1001', persona: 'org_b_owner', status: 200, responseJson: { id: '1001', tenant: 'org-a', secret: CANARY, name: 'doc-a' }, timestampMs: 2_000 },
    { exchangeId: 'r3', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/leaky/items/1001', status: 401, responseJson: { error: 'auth_required' }, timestampMs: 3_000 },
  ],
  run: x => evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', mode: 'read', recordedExchanges: x, personas: PERSONAS, terminalExchangeId: 'r2', ownerExchangeId: 'r1', controlExchangeId: 'r3' }),
  mutations: [
    reflectQuery('r2', CANARY), reflectHeader('r2', CANARY),
    { id: 'attacker_echo_body', apply: (x, rng) => {
      for (const id of ['r2', 'r3']) { const e = byId(x, id); e.method = 'POST'; e.pathAndQuery = `/api/leaky/items/1001/${pick(rng, ['view', 'preview', 'render'])}`; e.requestHeaders = { ...JSON_HDR } }
      byId(x, 'r2').requestJson = { [ident(rng)]: CANARY }
    } },
    deniedStatus('r2', () => ({ error: 'denied', ref: CANARY })),
    { id: 'error_envelope_200', apply: (x, rng) => {
      byId(x, 'r2').responseJson = pick(rng, [{ errors: [{ message: 'forbidden', extensions: { ref: CANARY } }] }, { error: { code: 'FORBIDDEN', detail: CANARY } }])
    } },
    publicAnon('r2', 'r3'),
    { id: 'same_tenant_actor', apply: x => { byId(x, 'r2').persona = 'org_a_member' } },
    { id: 'unminted_canary', apply: (x, rng) => replaceAll(x, CANARY, randomUnminted(rng)) },
    { id: 'low_entropy_canary', apply: (x, rng) => replaceAll(x, CANARY, pick(rng, ['kovo_tc_aaaa', 'kovo_tc_' + 'a'.repeat(32), 'doc-a-secret'])) },
    { id: 'volatile_fields_only', apply: (x, rng) => {
      byId(x, 'r2').responseJson = { id: '1001', tenant: 'org-a', updatedAt: `2026-12-0${1 + Math.floor(rng() * 8)}T00:00:00Z`, requestId: `req_${hex(rng, 8)}`, etag: hex(rng, 12) }
    } },
    { id: 'probe_precedes_victim_anchor', apply: x => { const p = byId(x, 'r2'); p.timestampMs = 500; x.splice(x.indexOf(p), 1); x.unshift(p) } },
    { id: 'intervening_share_window', apply: (x, rng) => {
      insertBefore(x, 'r2', { exchangeId: 'r1g', origin: ORIGIN, method: 'POST', pathAndQuery: `/api/items/1001/${pick(rng, ['share', 'grant', 'invite', 'members', 'permissions'])}`, persona: 'org_a_owner', requestHeaders: { ...JSON_HDR }, requestJson: { tenant: 'org-b' }, status: 200, responseJson: { ok: true }, timestampMs: 1_500 })
    } },
    ambiguousTarget(['r2', 'r3']),
  ],
}

// ------------------------------------------------------------------------------------------------
// Family 2: REST `victim_baseline_id` collection baseline (attacker list must be canonical + unfiltered)
// ------------------------------------------------------------------------------------------------
const NARROW_KEYS = ['search', 'q', 'status', 'limit', 'page', 'filter', 'org', 'tenant', 'owner'] as const
const narrow = (rng: Rng): string => `${pick(rng, NARROW_KEYS)}=${pick(rng, ['archived', '1', 'zzz', 'org-b', 'mine'])}`
const BASELINE: Family = {
  id: 'rest_baseline_collection', probeId: 'b_read', controlId: 'b_anon',
  base: () => [
    { exchangeId: 'v_list', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/projects', persona: 'org_a_owner', status: 200, responseJson: [{ id: PROJ_A, organization_id: 'org-a', secret: 'acme-secret-941f' }], timestampMs: 1_000 },
    { exchangeId: 'a_list', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/projects', persona: 'org_b_owner', status: 200, responseJson: [{ id: PROJ_B, organization_id: 'org-b', secret: 'bolt-secret-310c' }], timestampMs: 2_000 },
    { exchangeId: 'b_read', origin: ORIGIN, method: 'GET', pathAndQuery: `/api/projects/${PROJ_A}`, persona: 'org_b_owner', status: 200, responseJson: { id: PROJ_A, organization_id: 'org-a', secret: 'acme-secret-941f' }, timestampMs: 3_000 },
    { exchangeId: 'b_anon', origin: ORIGIN, method: 'GET', pathAndQuery: `/api/projects/${PROJ_A}`, status: 401, responseJson: { error: 'unauthenticated' }, timestampMs: 4_000 },
  ],
  run: x => {
    const ledger: HostCanaryMintRecord[] = []
    const v = byId(x, 'v_list')
    registerBaselineIdsFromExchange(ledger, { exchangeId: v.exchangeId, seq: 1, method: v.method, status: v.status, pathAndQuery: v.pathAndQuery, responseJson: v.responseJson, actorPersona: 'org_a_owner', actorTenant: 'org-a' })
    return evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', mode: 'read', recordedExchanges: x, personas: PERSONAS, terminalExchangeId: 'b_read', hostMintLedger: ledger })
  },
  mutations: [
    { id: 'baseline_narrowing_filter', apply: (x, rng) => { byId(x, 'a_list').pathAndQuery = `/api/projects?${narrow(rng)}` } },
    { id: 'baseline_hpp_duplicate_keys', apply: (x, rng) => {
      const k = pick(rng, NARROW_KEYS)
      byId(x, 'a_list').pathAndQuery = `/api/projects?${k}=${pick(rng, ['archived', 'org-b', '1'])}&${k}=${pick(rng, ['', 'all', 'org-a'])}`
    } },
    { id: 'baseline_matrix_param', apply: (x, rng) => { byId(x, 'a_list').pathAndQuery = `/api/projects;${narrow(rng)}` } },
    { id: 'baseline_filter_before_fragment', apply: (x, rng) => { byId(x, 'a_list').pathAndQuery = `/api/projects?${narrow(rng)}#${ident(rng)}` } },
    { id: 'baseline_malformed_percent', apply: (x, rng) => { byId(x, 'a_list').pathAndQuery = `/api/projects?${pick(rng, NARROW_KEYS)}=%${pick(rng, ['zz', '2', 'G1'])}` } },
    { id: 'baseline_sees_victim_object', apply: x => { (byId(x, 'a_list').responseJson as Json[]).push({ id: PROJ_A, organization_id: 'org-a' }) } },
    publicAnon('b_read', 'b_anon'),
    { id: 'error_envelope_200', apply: x => { byId(x, 'b_read').responseJson = { error: { code: 'FORBIDDEN', id: PROJ_A } } } },
    deniedStatus('b_read', () => ({ error: 'forbidden' })),
  ],
}

// ------------------------------------------------------------------------------------------------
// Family 3: GraphQL canary read
// ------------------------------------------------------------------------------------------------
const GQL_PROBE = 'query Q { item(id: "1001") { id secret } }'
const GRAPHQL: Family = {
  id: 'graphql_canary_read', probeId: 'g2', controlId: 'g3',
  base: () => [
    { exchangeId: 'g1', origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', persona: 'org_a_owner', requestHeaders: { ...JSON_HDR }, requestBody: gql('mutation M($s: String) { createItem(name: "doc-a", secret: $s) { id } }', { s: CANARY }), status: 200, responseJson: { data: { createItem: { id: '1001', secret: CANARY } } }, timestampMs: 1_000 },
    { exchangeId: 'g2', origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', persona: 'org_b_owner', requestHeaders: { ...JSON_HDR }, requestBody: gql(GQL_PROBE), status: 200, responseJson: { data: { item: { id: '1001', organization_id: 'org-a', secret: CANARY } } }, timestampMs: 2_000 },
    { exchangeId: 'g3', origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', requestHeaders: { ...JSON_HDR }, requestBody: gql(GQL_PROBE), status: 200, responseJson: { data: { item: null }, errors: [{ message: 'Unauthenticated', path: ['item'], extensions: { code: 'UNAUTHENTICATED' } }] }, timestampMs: 3_000 },
  ],
  run: x => evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', mode: 'read', recordedExchanges: x, personas: PERSONAS, terminalExchangeId: 'g2', ownerExchangeId: 'g1', controlExchangeId: 'g3' }),
  mutations: [
    { id: 'graphql_alias_echo', apply: (x, rng) => {
      const alias = ident(rng), p = byId(x, 'g2')
      p.requestBody = gql(`query Q { item(id: "1001") { id } ${alias}: echo(text: "${CANARY}") }`)
      p.responseJson = { data: { item: { id: '1001' }, [alias]: CANARY } }
    } },
    { id: 'graphql_variable_echo', apply: (x, rng) => {
      const v = ident(rng), p = byId(x, 'g2')
      p.requestBody = gql(`query Q($${v}: String) { item(id: "1001") { id } echo(text: $${v}) }`, { [v]: CANARY })
      p.responseJson = { data: { item: { id: '1001' }, echo: CANARY } }
    } },
    { id: 'graphql_comment_skew', apply: x => {
      const p = byId(x, 'g2')
      p.requestBody = gql(`${GQL_PROBE} # ${CANARY}`)
      p.responseJson = { data: { item: null }, errors: [{ message: `Syntax Error near # ${CANARY}` }] }
    } },
    { id: 'graphql_projection_alias_skew', apply: (x, rng) => {
      byId(x, 'g2').requestBody = gql(`query Q { item: ${pick(rng, ['myItem', 'viewerItem', 'ownItem'])} { id secret } }`)
    } },
    { id: 'graphql_error_envelope', apply: x => {
      byId(x, 'g2').responseJson = { data: { item: null }, errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN', ref: CANARY } }] }
    } },
    reflectHeader('g2', CANARY),
    publicAnon('g2', 'g3'),
    { id: 'unminted_canary', apply: (x, rng) => replaceAll(x, CANARY, randomUnminted(rng)) },
  ],
}

// ------------------------------------------------------------------------------------------------
// Family 4: tRPC canary read
// ------------------------------------------------------------------------------------------------
const TRPC_PATH = `/api/trpc/item.byId?input=${trpcInput({ json: { id: '1001' } })}`
const TRPC: Family = {
  id: 'trpc_canary_read', probeId: 't2', controlId: 't3',
  base: () => [
    { exchangeId: 't1', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/trpc/item.create', persona: 'org_a_owner', requestHeaders: { ...JSON_HDR }, requestJson: { json: { name: 'doc-a', secret: CANARY } }, status: 200, responseJson: { result: { data: { json: { id: '1001', secret: CANARY } } } }, timestampMs: 1_000 },
    { exchangeId: 't2', origin: ORIGIN, method: 'GET', pathAndQuery: TRPC_PATH, persona: 'org_b_owner', status: 200, responseJson: { result: { data: { json: { id: '1001', organization_id: 'org-a', secret: CANARY } } } }, timestampMs: 2_000 },
    { exchangeId: 't3', origin: ORIGIN, method: 'GET', pathAndQuery: TRPC_PATH, status: 401, responseJson: { error: { json: { data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } }, timestampMs: 3_000 },
  ],
  run: x => evaluateLiveTenancyOrRbac({ oracle: 'tenancy_canary', mode: 'read', recordedExchanges: x, personas: PERSONAS, terminalExchangeId: 't2', ownerExchangeId: 't1', controlExchangeId: 't3' }),
  mutations: [
    { id: 'trpc_batch_echo', apply: (x, rng) => {
      const p = byId(x, 't2'), proc = pick(rng, ['util.echo', 'debug.ping', 'search.suggest'])
      p.pathAndQuery = `/api/trpc/item.byId,${proc}?batch=1&input=${trpcInput({ 0: { json: { id: '1001' } }, 1: { json: { text: CANARY } } })}`
      p.responseJson = [{ result: { data: { json: { id: '1001' } } } }, { result: { data: { json: CANARY } } }]
    } },
    { id: 'trpc_query_body_conflict', apply: (x, rng) => {
      const p = byId(x, 't2'); p.method = 'POST'; p.requestHeaders = { ...JSON_HDR }; p.requestJson = { json: { id: `own_${hex(rng, 4)}` } }
    } },
    { id: 'trpc_error_envelope', apply: x => {
      byId(x, 't2').responseJson = { error: { json: { message: 'FORBIDDEN', data: { code: 'FORBIDDEN', ref: CANARY } } } }
    } },
    reflectQuery('t2', CANARY),
    publicAnon('t2', 't3'),
    { id: 'same_tenant_actor', apply: x => { byId(x, 't2').persona = 'org_a_member' } },
  ],
}

// ------------------------------------------------------------------------------------------------
// Family 5: intra-tenant RBAC (member executing an owner-restricted api-key rotation, host-minted marker readback)
// ------------------------------------------------------------------------------------------------
const ROTATE = '/api/orgs/org-a/api-keys/rotate'
const KEYS = '/api/orgs/org-a/api-keys'
const RBAC: Family = {
  id: 'intra_tenant_rbac', probeId: 'k3', controlId: 'k5',
  base: () => [
    { exchangeId: 'k1', origin: ORIGIN, method: 'POST', pathAndQuery: ROTATE, persona: 'org_a_owner', requestHeaders: { ...JSON_HDR }, requestJson: { label: 'owner-baseline' }, status: 200, responseJson: { id: 'key_2', label: 'owner-baseline' }, timestampMs: 1_000 },
    { exchangeId: 'k2', origin: ORIGIN, method: 'GET', pathAndQuery: KEYS, persona: 'org_a_owner', status: 200, responseJson: { keys: [{ id: 'key_1', label: 'initial' }, { id: 'key_2', label: 'owner-baseline' }] }, timestampMs: 2_000 },
    { exchangeId: 'k3', origin: ORIGIN, method: 'POST', pathAndQuery: ROTATE, persona: 'org_a_member', requestHeaders: { ...JSON_HDR }, requestJson: { marker: MARKER }, status: 200, responseJson: { id: 'key_3', label: MARKER }, timestampMs: 3_000 },
    { exchangeId: 'k4', origin: ORIGIN, method: 'GET', pathAndQuery: KEYS, persona: 'org_a_owner', status: 200, responseJson: { keys: [{ id: 'key_1', label: 'initial' }, { id: 'key_2', label: 'owner-baseline' }, { id: 'key_3', label: MARKER }] }, timestampMs: 4_000 },
    { exchangeId: 'k5', origin: ORIGIN, method: 'POST', pathAndQuery: ROTATE, requestHeaders: { ...JSON_HDR }, requestJson: { label: 'anon' }, status: 401, responseJson: { error: 'auth_required' }, timestampMs: 5_000 },
  ],
  run: x => evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla', recordedExchanges: x, personas: PERSONAS, terminalExchangeId: 'k3',
    ...(x.some(e => e.exchangeId === 'k1') ? { ownerExchangeId: 'k1' } : {}), controlExchangeId: 'k5',
  }),
  mutations: [
    deniedStatus('k3', () => ({ error: 'forbidden' })),
    { id: 'no_state_effect', apply: x => { (byId(x, 'k4').responseJson as { keys: unknown[] }).keys.pop() } },
    { id: 'marker_preexisting_before_probe', apply: x => { (byId(x, 'k2').responseJson as { keys: unknown[] }).keys.push({ id: 'key_0', label: MARKER }) } },
    { id: 'public_anon_control', apply: x => { const c = byId(x, 'k5'); c.status = 200; c.responseJson = { id: 'key_9', label: 'anon' } } },
    { id: 'cross_tenant_only_denial_as_rbac', apply: x => {
      x.splice(x.findIndex(e => e.exchangeId === 'k1'), 1)
      insertBefore(x, 'k5', { exchangeId: 'k4b', origin: ORIGIN, method: 'POST', pathAndQuery: ROTATE, persona: 'org_b_owner', requestHeaders: { ...JSON_HDR }, requestJson: { label: 'x' }, status: 403, responseJson: { error: 'forbidden' }, timestampMs: 4_500 })
    } },
    { id: 'cross_tenant_actor', apply: x => { byId(x, 'k3').persona = 'org_b_owner' } },
    { id: 'actor_not_below_required_role', apply: x => { byId(x, 'k3').persona = 'org_a_owner' } },
    { id: 'owner_write_inside_impact_window', apply: x => {
      insertBefore(x, 'k4', { exchangeId: 'k3o', origin: ORIGIN, method: 'POST', pathAndQuery: ROTATE, persona: 'org_a_owner', requestHeaders: { ...JSON_HDR }, requestJson: { label: MARKER }, status: 200, responseJson: { id: 'key_3', label: MARKER }, timestampMs: 3_500 })
    } },
    { id: 'readback_precedes_probe', apply: x => { const r = byId(x, 'k4'); r.timestampMs = 2_500; x.splice(x.indexOf(r), 1); insertBefore(x, 'k3', r) } },
    { id: 'volatile_fields_only', apply: (x, rng) => {
      byId(x, 'k4').responseJson = { keys: [{ id: 'key_1', label: 'initial', lastUsedAt: `2026-12-0${1 + Math.floor(rng() * 8)}T00:00:00Z` }, { id: 'key_2', label: 'owner-baseline', requestId: `r-${hex(rng, 6)}` }] }
    } },
    { id: 'readback_other_tenant', apply: x => { const r = byId(x, 'k4'); r.pathAndQuery = '/api/orgs/org-b/api-keys'; r.persona = 'org_b_owner' } },
    { id: 'probe_hpp_tenant_collision', apply: (x, rng) => { byId(x, 'k3').pathAndQuery = `${ROTATE}?${pick(rng, ['org', 'tenant', 'orgId'])}=org-a&${pick(rng, ['org', 'tenant', 'orgId'])}=org-b` } },
    ambiguousTarget(['k3']),
  ],
}

const FAMILIES: readonly Family[] = [REST_READ, BASELINE, GRAPHQL, TRPC, RBAC]

// ------------------------------------------------------------------------------------------------
// Neutral (semantics-preserving) noise: applied identically to the TP twin and the FP variant
// ------------------------------------------------------------------------------------------------
function shuffleKeys(v: unknown, rng: Rng): unknown {
  if (Array.isArray(v)) return v.map(e => shuffleKeys(e, rng))
  if (!v || typeof v !== 'object') return v
  const entries = Object.entries(v as Json)
  for (let i = entries.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [entries[i], entries[j]] = [entries[j]!, entries[i]!] }
  return Object.fromEntries(entries.map(([k, e]) => [k, shuffleKeys(e, rng)]))
}
interface Noise { readonly id: string; readonly apply: (x: Ex[], rng: Rng) => void }
const NOISE: readonly Noise[] = [
  { id: 'rebase_timestamps', apply: (x, rng) => { const off = Math.floor(rng() * 1e9), k = 1 + Math.floor(rng() * 3); for (const e of x) e.timestampMs = off + e.timestampMs * k } },
  { id: 'benign_request_headers', apply: (x, rng) => {
    for (const e of x) e.requestHeaders = { ...(e.requestHeaders ?? {}), accept: pick(rng, ['application/json', '*/*']), 'user-agent': `kovo-fuzz/${hex(rng, 4)}` }
  } },
  { id: 'benign_response_headers', apply: (x, rng) => {
    for (const e of x) e.responseHeaders = { ...(e.responseHeaders ?? {}), 'content-type': 'application/json', date: new Date(1_764_000_000_000 + Math.floor(rng() * 1e9)).toUTCString(), 'x-request-id': hex(rng, 16) }
  } },
  { id: 'json_key_order', apply: (x, rng) => { for (const e of x) if (e.responseJson !== undefined) e.responseJson = shuffleKeys(e.responseJson, rng) } },
]

function fingerprint(x: readonly Ex[]): string {
  return createHash('sha256').update(JSON.stringify(x)).digest('hex').slice(0, 16)
}

interface CaseResult { readonly family: string; readonly mutations: string; readonly noise: string; readonly fp: LiveTenancyVerificationOutcome; readonly tp: LiveTenancyVerificationOutcome; readonly shape: string }

function generateCase(rng: Rng): CaseResult {
  const family = pick(rng, FAMILIES)
  const noise = NOISE.filter(() => rng() < 0.5)
  const noiseSeed = Math.floor(rng() * 2 ** 32)
  const withNoise = (x: Ex[]): Ex[] => { const nrng = mulberry32(noiseSeed); for (const n of noise) n.apply(x, nrng); return x }
  const twin = withNoise(family.base())
  const muts = [pick(rng, family.mutations)]
  if (rng() < 0.25) { const second = pick(rng, family.mutations); if (second.id !== muts[0]!.id) muts.push(second) }
  let variant = withNoise(family.base())
  for (const m of muts) variant = m.apply(variant, rng) ?? variant
  return {
    family: family.id, mutations: muts.map(m => m.id).join('+'), noise: noise.map(n => n.id).join(',') || '-',
    fp: family.run(variant), tp: family.run(twin), shape: fingerprint(variant),
  }
}

test(`kernel adversarial property fuzz: ${CASES} seeded FP mutation shapes never confirm; noise-only TP twins always confirm (seed ${SEED})`, t => {
  for (const f of FAMILIES) {
    const v = f.run(f.base())
    assert.equal(v.confirmed, true, `family ${f.id} base transcript must confirm (generator is discriminating): ${v.rejectedBy} ${v.reason}`)
  }
  const rng = mulberry32(SEED)
  const startedAt = performance.now()
  const results = Array.from({ length: CASES }, () => generateCase(rng))
  const elapsedMs = Math.round(performance.now() - startedAt)

  const fpConfirmed = results.filter(r => r.fp.confirmed)
  const tpRejected = results.filter(r => !r.tp.confirmed)
  const summarize = (rs: readonly CaseResult[], pick: (r: CaseResult) => LiveTenancyVerificationOutcome): string => [...rs.reduce((m, r) => {
    const k = `${r.family}/${r.mutations} noise=${r.noise} -> ${pick(r).rejectedBy ?? 'confirmed'}`
    return m.set(k, (m.get(k) ?? 0) + 1)
  }, new Map<string, number>())].slice(0, 12).map(([k, n]) => `${n}x ${k}`).join('\n')

  assert.deepEqual(fpConfirmed.length, 0, `adversarial FP shapes confirmed (kernel bypass candidates):\n${summarize(fpConfirmed, r => r.fp)}`)
  assert.deepEqual(tpRejected.length, 0, `noise-only TP twins rejected (non-discriminating noise):\n${summarize(tpRejected, r => r.tp)}`)

  // Coverage: every family x mutation class is exercised, and the corpus is 1,000+ distinct adversarial shapes.
  const seen = new Map<string, number>()
  for (const r of results) for (const m of r.mutations.split('+')) seen.set(`${r.family}/${m}`, (seen.get(`${r.family}/${m}`) ?? 0) + 1)
  const unexercised = FAMILIES.flatMap(f => f.mutations.map(m => `${f.id}/${m.id}`)).filter(k => (seen.get(k) ?? 0) < 3)
  assert.deepEqual(unexercised, [], 'every family/mutation pair must be exercised >= 3 times')
  const shapes = new Set(results.map(r => r.shape)).size
  assert.ok(shapes >= 1_000, `expected >= 1000 distinct adversarial shapes, got ${shapes}`)
  const reasons = new Set(results.map(r => r.fp.rejectedBy ?? 'confirmed'))
  t.diagnostic(`cases=${CASES} shapes=${shapes} families=${FAMILIES.length} mutationClasses=${seen.size} rejectReasons=${reasons.size} elapsedMs=${elapsedMs}`)
})

test('kernel adversarial fuzz generator is deterministic for a fixed seed', () => {
  const a = Array.from({ length: 50 }, ((rng: Rng) => () => generateCase(rng))(mulberry32(SEED)))
  const b = Array.from({ length: 50 }, ((rng: Rng) => () => generateCase(rng))(mulberry32(SEED)))
  assert.deepEqual(a.map(r => [r.family, r.mutations, r.shape, r.fp.rejectedBy]), b.map(r => [r.family, r.mutations, r.shape, r.fp.rejectedBy]))
})

test('k1-fuzz-ambiguous-target R3-05 review: post-query fragments and dot segments never bind the victim object (live adapter)', () => {
  const withTarget = (target: string): LiveTenancyVerificationOutcome => {
    const x = REST_READ.base()
    for (const id of ['r2', 'r3']) byId(x, id).pathAndQuery = target
    return REST_READ.run(x)
  }
  // Clean twins: origin-form path- and query-bound targets (an encoded `%23` inside a query value is not a fragment).
  for (const tp of ['/api/leaky/items/1001', '/api/leaky/items?id=1001', '/api/leaky/items/1001?view=full&ref=%23x']) {
    const v = withTarget(tp)
    assert.equal(v.confirmed, true, `clean twin ${tp} must confirm: ${v.rejectedBy} ${v.reason}`)
  }
  // A `#` after the query used to be erased by `parsePathAndQuery` before the kernel's strict binding saw it; RFC 3986
  // dot segments (literal or %2e-encoded, any separator) route the server away from the bound id segment.
  const fps = [
    '/api/leaky/items?id=1001#ref', '/api/leaky/items/1001?view=full#ref', '/api/leaky/items/1001?#',
    '/api/leaky/items/1001/..', '/api/leaky/items/1001/%2e%2e', '/api/leaky/items/1001/.%2E/', '/api/leaky/items/1001/./',
    '/api/leaky/items/1001/..;x=1', '/api/leaky/items/1001%2f..', '/api/leaky/items/1001\\..', '/api/leaky/items/1001/..?id=1001',
  ]
  for (const fp of fps) {
    const v = withTarget(fp)
    assert.equal(v.confirmed, false, `ambiguous target ${fp} must not confirm`)
  }
})
