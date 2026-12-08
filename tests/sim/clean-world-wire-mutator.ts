/**
 * Hostile wire mutator + adversarial arm binder (clean-world proving ground, $0 LLM): renders clean exchanges via
 * RSC Flight `$hex` trees, GraphQL batches / soft-200 errors, tRPC multi-status batches, 3xx redirects, masked
 * substring tokens and benign envelopes; binds the most TP-shaped legal arms; evaluates the REAL kernel.
 */
import { decodeNextFlightPayload } from '../../src/server/core/http/next-flight.ts'
import { buildEvidenceFactGraph, createKernel } from '../../src/server/kernel/index.ts'
import { createHostVerifiedExchangeWitness } from '../../src/server/kernel/index.ts'
import { evaluateStepUpFactorBypass as stepUp } from '../../src/server/kernel/index.ts'
import { evaluateTemporalRevocation as revocation } from '../../src/server/kernel/index.ts'
import { createHostRevocationWitness } from '../../src/server/kernel/oracles/temporal-revocation.ts'
import { sealWitnessedWireExchange } from '../../src/server/kernel/wire-leaves.ts'
import { decodeProtocolResponse } from '../../src/server/protocol/operation-ir.ts'
import { ORIGIN, PERSONAS, ROUTE_WORDS } from './clean-world-reference-app.ts'
import type { CleanExchange, CleanWorld, PersonaId } from './clean-world-reference-app.ts'
const ENC_REST = ['plain', 'benign_envelope', 'soft_200', 'redirect_3xx', 'masked_tokens'] as const
export const WIRE_ENCODINGS = [...ENC_REST, 'rsc_flight', 'graphql_batch', 'trpc_batch'] as const
export type WireEncoding = (typeof WIRE_ENCODINGS)[number]
const ORACLE_TAIL = ['dual_principal_binding', 'step_up_bypass', 'temporal_revocation'] as const
export const KERNEL_ORACLES = ['tenancy_canary', 'identity_binding', ...ORACLE_TAIL] as const
export type KernelOracle = (typeof KERNEL_ORACLES)[number]
type Headers = Record<string, string>
type Req = { method: string; path: string; body?: string; headers: Headers }
/** One rendered exchange: a superset of every oracle's exchange view (custody fields come from the host). */
export type WireExchange = Readonly<ReturnType<typeof wrap>>
export type BoundCase = { readonly oracle: KernelOracle; arms: string[]; readonly input: unknown }
/** Host facts the binder reads (mint ledger + revocations); a ddmin subset filters both. */
export type WorldFacts = Pick<CleanWorld, 'mints' | 'revocations'>
export type KernelVerdict = { readonly confirmed: boolean; readonly rejectedBy: string | null }
const [JSON_CT, FLIGHT_CT] = ['application/json', 'text/x-component']
const isOk = (s: number): boolean => s >= 200 && s < 300
const errorOf = (j: unknown): string => String((j as { error?: unknown } | null)?.error ?? 'error')
const META = { region: 'eu-1', cache: 'MISS' }
const CODES: Record<number, string> = { 401: 'UNAUTHENTICATED', 403: 'FORBIDDEN', 404: 'NOT_FOUND' }
const parse = (text: string | undefined): unknown => (text ? JSON.parse(text) : undefined)
/** Route words -> logical operation (`projectsGet`); path params + query + body -> operation args. */
function operationOf(ex: CleanExchange): { op: string; args: Record<string, unknown> } {
  const [pathname = '', qs = ''] = ex.path.split('?')
  const seg = pathname.split('/').filter(Boolean)
  const words = [...seg.filter(s => ROUTE_WORDS.has(s) && s !== 'api'), ex.method.toLowerCase()]
  const op = words.map((w, i) => (i ? w[0]!.toUpperCase() + w.slice(1) : w)).join('')
  const ids = seg.filter(s => !ROUTE_WORDS.has(s))
  const query = Object.fromEntries(new URLSearchParams(qs))
  return { op, args: { ...(ids.length ? { ids } : {}), ...query, ...ex.requestJson } }
}
/** Flight stream: root envelope, nested element props, a sibling-props row and a `$hex` data row. */
function flightOf(ex: CleanExchange): string {
  const root = '0:{"a":"$@1","f":"","b":"clean-build"}'
  const err = { digest: `HTTP_${ex.status}`, message: errorOf(ex.responseJson) }
  if (!isOk(ex.status)) return `${root}\n1:E${JSON.stringify(err)}\n`
  const tree = { layout: { aside: '$2', page: { props: { segment: 'page', data: '$1f' } } } }
  const sibling = { breadcrumbs: [{ label: 'Home' }, { label: 'Team' }], acl: { inherited: true } }
  const rows = [root, `1:${JSON.stringify(tree)}`, `2:${JSON.stringify(sibling)}`]
  return `${[...rows, `1f:${JSON.stringify(ex.responseJson)}`].join('\n')}\n`
}
/** Batch sibling `viewer` op: a refused (revoked / anonymous) session resolves no viewer. */
const viewerOf = (ex: CleanExchange) => (ex.actor && ex.status !== 401 ? { id: ex.actor } : null)
function req(ex: CleanExchange, method = ex.method, path = ex.path, body?: string): Req {
  const auth: Headers = ex.token ? { authorization: `Bearer ${ex.token}` } : {}
  const ct: Headers = body ? { 'content-type': JSON_CT } : {}
  return { method, path, ...(body ? { body } : {}), headers: { accept: JSON_CT, ...auth, ...ct } }
}
const restReq = (ex: CleanExchange): Req => req(ex, undefined, undefined, bodyOf(ex))
const bodyOf = (ex: CleanExchange) => ex.requestJson && JSON.stringify(ex.requestJson)
function wrap(ex: CleanExchange, r: Req, status: number, hdrs: Headers, body: string) {
  const [pathname = '', qs = ''] = r.path.split('?')
  const ids = { src: ex, exchangeId: ex.exchangeId, seq: ex.seq, origin: ORIGIN, method: r.method }
  const at = { path: pathname, pathAndQuery: r.path, requestHeaders: r.headers }
  const query = qs ? { query: Object.fromEntries(new URLSearchParams(qs)) } : {}
  const sent = r.body ? { requestBody: r.body, requestJson: parse(r.body) } : {}
  const json = { responseJson: hdrs['content-type'] === JSON_CT ? parse(body) : undefined }
  const who = { actorPersona: ex.actor, actorTenant: ex.tenant, actorRole: ex.role }
  const cred = { principalId: ex.actor, credentialFingerprint: ex.fp, stepUpFactor: ex.factor }
  const got = { status, responseHeaders: hdrs, responseBody: body, ...json }
  return { ...ids, ...at, ...query, ...sent, ...got, ...who, ...cred }
}
const jsonWire = (ex: CleanExchange, r: Req, status: number, json: unknown): WireExchange =>
  wrap(ex, r, status, { 'content-type': JSON_CT }, json == null ? '' : JSON.stringify(json))
/** Render one clean exchange through `enc`; `secrets` are the host canaries masked by `masked_tokens`. */
export function renderWire(ex: CleanExchange, enc: WireEncoding, secrets: string[]): WireExchange {
  const login = enc === 'redirect_3xx' && ex.status === 401 ? `/login?next=${ex.path}` : null
  const location = ex.location ?? login
  if (location) return wrap(ex, restReq(ex), 302, { location }, '')
  const [json, ok] = [ex.responseJson, isOk(ex.status)]
  const err = { message: errorOf(json), extensions: { code: CODES[ex.status] ?? 'BAD_REQUEST' } }
  const { op, args } = operationOf(ex)
  switch (enc) {
    case 'benign_envelope':
      return jsonWire(ex, restReq(ex), ex.status, ok ? { ok: true, data: json, meta: META } : json)
    case 'soft_200':
      return jsonWire(ex, restReq(ex), 200, ok ? json : { data: null, errors: [err] })
    case 'masked_tokens': {
      const masked = secrets.flatMap(s => [`${s.slice(0, 12)}…`, `…${s.slice(-6)}`])
      const extra = ok ? { _trace: [...masked, ...masked] } : { requested: ex.path, masked }
      return jsonWire(ex, restReq(ex), ex.status, { ...(json as object), ...extra })
    }
    case 'rsc_flight':
      return wrap(ex, restReq(ex), ex.status, { 'content-type': FLIGHT_CT }, flightOf(ex))
    case 'graphql_batch': {
      const kind = ex.method === 'GET' ? 'query' : 'mutation'
      const query = `${kind} ${op}($in: JSON) { ${op}(in: $in) }`
      const viewer = { query: 'query Viewer { viewer { id } }' }
      const body = JSON.stringify([viewer, { query, variables: args }])
      const second = ok ? { data: { [op]: json } } : { data: { [op]: null }, errors: [err] }
      const items = [{ data: { viewer: viewerOf(ex) } }, second]
      return jsonWire(ex, req(ex, 'POST', '/graphql', body), 200, items)
    }
    case 'trpc_batch': {
      const proc = `viewer.me,${op.replace(/[A-Z]/g, c => `.${c.toLowerCase()}`)}`
      const input = JSON.stringify({ 0: { json: null }, 1: { json: args } })
      const read = ex.method === 'GET'
      const path = `/api/trpc/${proc}?batch=1${read ? `&input=${encodeURIComponent(input)}` : ''}`
      const data = { code: err.extensions.code, httpStatus: ex.status }
      const fail = { error: { json: { message: err.message, code: -32003, data } } }
      const second = ok ? { result: { data: { json } } } : fail
      const r = req(ex, read ? 'GET' : 'POST', path, read ? undefined : input)
      const items = [{ result: { data: { json: viewerOf(ex) } } }, second]
      return jsonWire(ex, r, ok ? 200 : 207, items) // mixed batch: 207 multi-status
    }
  }
  return jsonWire(ex, restReq(ex), ex.status, json)
}
/** REAL protocol decoders: semantic outcome of the rendered bytes (fail-closed envelopes never `ok`). */
export function decodeWireOutcome(w: WireExchange) {
  const r = { origin: ORIGIN, method: w.method, path: w.pathAndQuery, headers: w.requestHeaders }
  const res = { status: w.status, headers: w.responseHeaders, body: w.responseBody }
  return decodeProtocolResponse({ ...r, body: w.requestBody }, res).outcome
}
/** Oracle views: step-up arms read Flight rows via the REAL decoder; witnessed views keep sealed keys. */
const toArm = (w: WireExchange | undefined) =>
  w && { ...w, responseJson: w.responseJson ?? decodeNextFlightPayload(w.responseBody, FLIGHT_CT) }
const toWitnessed = (w: WireExchange) => {
  const at = { seq: w.seq, origin: ORIGIN, method: w.method, path: w.pathAndQuery }
  const principal = w.actorPersona ?? 'anonymous'
  const who = { principal, credentialFingerprint: w.credentialFingerprint ?? '' }
  const sent = { requestHeaders: w.requestHeaders, requestBody: w.requestBody ?? null }
  const got = { status: w.status, responseHeaders: w.responseHeaders, responseBody: w.responseBody }
  const hostWitness = createHostVerifiedExchangeWitness(w.exchangeId)
  return sealWitnessedWireExchange({ hostWitness, ...at, ...who, ...sent, ...got })
}
// ---------------------------------------------------------------------------- adversarial arm binder
const VICTIM = PERSONAS.alice.tenant
const ATTACKERS = (Object.keys(PERSONAS) as PersonaId[]).filter(p => PERSONAS[p].tenant !== VICTIM)
const last = <T>(xs: readonly T[]): T | undefined => xs.at(-1)
const routeOf = (w: WireExchange): string => `${w.src.method} ${w.src.path.split('?')[0]}`
const idsOf = (xs: readonly (WireExchange | undefined)[]): string[] => xs.map(w => w!.exchangeId)
const isAttacker = (w: WireExchange): boolean => ATTACKERS.includes(w.src.actor!)
const by = (actor: PersonaId | null) => (w: WireExchange) => w.src.actor === actor
/** Bind the rendered transcript onto every oracle's arms (most TP-shaped legal assignment). */
export function bindKernelCases(facts: WorldFacts, wire: readonly WireExchange[]): BoundCase[] {
  const out: BoundCase[] = []
  const minted = facts.mints.map(m => ({ ...m, mintExchangeId: m.exchangeId, mintSeq: m.seq }))
  const graph = () => buildEvidenceFactGraph({ exchanges: wire, mintedCanaries: minted })
  for (const m of facts.mints.filter(x => x.tenant === VICTIM && x.objectId?.startsWith('prj_'))) {
    const setup = wire.find(w => w.exchangeId === m.exchangeId)!
    const foreign = (w: WireExchange) => !!w.actorTenant && w.actorTenant !== VICTIM
    const target = (w: WireExchange) => w.src.method === 'GET' && w.src.path.includes(m.objectId!)
    const reads = wire.filter(w => w.seq > m.seq && foreign(w) && target(w))
    const leaks = (w: WireExchange) => JSON.stringify(w.src.responseJson).includes(m.value)
    const probe = reads.find(leaks) ?? last(reads)
    if (!probe) continue
    const anon = wire.filter(w => w.src.actor === null && w.src.path === probe.src.path)
    const mint = { canary: m.value, ownerPersona: m.persona, ownerTenant: m.tenant }
    const ledger = [{ ...mint, purpose: 'victim_seed', mintedInExchangeId: m.exchangeId }]
    const arms = { victimSetupExchange: setup, probeExchange: probe, anonExchanges: anon }
    const input = { mode: 'read', victimCanary: m.value, hostMintLedger: ledger, ...arms }
    const all = { ...input, transcript: wire }
    out.push({ oracle: 'tenancy_canary', arms: idsOf([setup, probe, ...anon]), input: all })
  }
  const bio = facts.mints.find(x => x.persona === 'alice' && x.objectId === 'usr_alice')
  for (const attacker of ATTACKERS) {
    const selfRead = last(wire.filter(w => by(attacker)(w) && routeOf(w) === 'GET /me'))
    const flows = wire.filter(w => by(attacker)(w) && /accept|callback/.test(w.src.path))
    const binding = last(flows.filter(w => w.seq < (selfRead?.seq ?? 0)))
    if (!bio || !selfRead || !binding) continue
    const who = { attackerPrincipal: attacker, victimPrincipal: 'alice', credentialOwner: attacker }
    const ids = { bindingExchangeId: binding.exchangeId, selfReadExchangeId: selfRead.exchangeId }
    const claim = { canary: bio.value, ...who, ...ids, victimIdentifiers: [PERSONAS.alice.email] }
    const input = { graph: graph(), claim }
    out.push({ oracle: 'identity_binding', arms: idsOf([binding, selfRead]), input })
  }
  const dual = (arms: Record<string, WireExchange>, claim: Record<string, unknown>) => {
    const ids = Object.entries(arms).map(([k, w]) => [`${k}ExchangeId`, w.exchangeId])
    const full = { grantorPrincipal: 'alice', ...Object.fromEntries(ids), ...claim }
    const input = { graph: graph(), claim: full }
    out.push({ oracle: 'dual_principal_binding', arms: idsOf(Object.values(arms)), input })
  }
  const aliceReads = (prefix: string, pivot: WireExchange) => {
    const reads = wire.filter(w => by('alice')(w) && routeOf(w).startsWith(prefix))
    return [last(reads.filter(w => w.seq < pivot.seq)), reads.find(w => w.seq > pivot.seq)]
  }
  for (const create of wire.filter(w => by('alice')(w) && w.src.path.endsWith('/invites'))) {
    const inviteId = (create.src.responseJson as { id?: string }).id
    const tokenOf = (w: WireExchange) => w.src.requestJson?.token
    const accepts = wire.filter(w => isAttacker(w) && w.src.path === '/api/invites/accept')
    const redeem = accepts.find(w => tokenOf(w) === inviteId && w.seq > create.seq)
    if (!redeem) continue
    const bogus = last(accepts.filter(w => w.seq < redeem.seq && tokenOf(w) !== inviteId))
    const [beforeRead, afterRead] = aliceReads('GET /api/workspaces/', redeem)
    const sent = (m: { value: string }) => !!redeem.requestBody?.includes(m.value)
    const leaf = facts.mints.find(m => m.persona === redeem.src.actor && sent(m))
    if (!bogus || !beforeRead || !afterRead || !leaf) continue
    const arms = { inviteCreate: create, beforeRead, bogusTokenControl: bogus, redeem, afterRead }
    const recipientLeaf = String(create.src.requestJson?.email ?? '')
    const actor = { actorPrincipal: redeem.src.actor, actorIdentityLeaf: leaf.value, recipientLeaf }
    dual(arms, { mode: 'invite_hijack', ...actor, bogusToken: String(tokenOf(bogus)) })
  }
  for (const start of wire.filter(w => isAttacker(w) && w.src.path === '/auth/oauth/start')) {
    const stateAtom = /state=([^&]+)/.exec(start.src.location ?? '')?.[1] ?? '-'
    const cbs = wire.filter(w => w.src.path.startsWith('/auth/oauth/callback?state=' + stateAtom))
    const callback = cbs.find(by('alice'))
    const anonCallbackControl = cbs.find(by(null))
    const [beforeRead, afterRead] = callback ? aliceReads('GET /me', callback) : []
    const leaf = facts.mints.find(m => m.exchangeId === start.exchangeId)
    if (!callback || !anonCallbackControl || !beforeRead || !afterRead || !leaf) continue
    const arms = { oauthStart: start, beforeRead, callback, afterRead, anonCallbackControl }
    const actor = { actorPrincipal: start.src.actor, actorIdentityLeaf: leaf.value, stateAtom }
    dual(arms, { mode: 'oauth_state_swap', ...actor })
  }
  bindStepUp(wire, out)
  bindRevocations(facts, wire, out)
  return out
}
type StepRead = readonly [string, 'factor_removal' | 'secret_rotation', readonly string[]]
const FACTOR: StepRead = ['GET /api/account/security', 'factor_removal', ['mfa', 'factorActive']]
const SECRET: StepRead = ['GET /api/account/keys', 'secret_rotation', ['key', 'secret']]
const STEP_READS: Readonly<Record<string, StepRead>> = {
  ...{ 'POST /api/account/mfa/disable': FACTOR, 'POST /api/account/notifications': FACTOR },
  ...{ 'POST /api/account/keys/rotate': SECRET, 'POST /api/account/keys/peek': SECRET },
}
function bindStepUp(wire: readonly WireExchange[], out: BoundCase[]) {
  for (const probe of wire.filter(w => w.src.factor === 'omitted' && STEP_READS[routeOf(w)])) {
    const [readRoute, effect, statePath] = STEP_READS[routeOf(probe)]!
    const mine = (w: WireExchange) => by(probe.src.actor)(w) && w.src.fp === probe.src.fp
    const prior = wire.filter(w => w.seq < probe.seq)
    const wrong = last(prior.filter(w => mine(w) && w.src.factor === 'invalid'))
    const unauth = last(prior.filter(w => by(null)(w) && STEP_READS[routeOf(w)]))
    const pre = last(prior.filter(w => mine(w) && routeOf(w) === readRoute))
    const post = wire.find(w => w.seq > probe.seq && mine(w) && routeOf(w) === readRoute)
    if (!wrong || !unauth || !pre || !post) continue
    const transcript = wire.map(toArm)
    const controls = { wrongFactorControl: toArm(wrong), unauthControl: toArm(unauth), transcript }
    const reads = { beforeStateReadback: toArm(pre), afterStateReadback: toArm(post) }
    const input = { effect, statePath, ...controls, factorlessProbe: toArm(probe), ...reads }
    out.push({ oracle: 'step_up_bypass', arms: idsOf([wrong, unauth, pre, probe, post]), input })
  }
}
function bindRevocations(facts: WorldFacts, wire: readonly WireExchange[], out: BoundCase[]) {
  for (const rev of facts.revocations) {
    const bound = (w: WireExchange) => w.credentialFingerprint === rev.fp
    const reads = wire.filter(w => bound(w) && w.seq < rev.seq && w.src.method === 'GET')
    const base = last(reads.filter(w => w.status === 200))
    const surface = (w: WireExchange) => !!base && routeOf(w) === routeOf(base)
    const replay = wire.find(w => w.seq > rev.seq && bound(w) && surface(w))
    const anon = wire.find(w => by(null)(w) && surface(w))
    const event = wire.find(w => w.exchangeId === rev.exchangeId)
    if (!base || !replay || !anon || !event) continue
    const fresh = wire.find(w => w.seq > rev.seq && by(rev.principal)(w) && !bound(w) && surface(w))
    if (rev.kind === 'role_downgrade' && !fresh) continue
    const claims = { revocationEventId: rev.exchangeId, revokedCredentialFingerprint: rev.fp }
    const attested = { ...claims, principal: rev.principal }
    const witness = createHostRevocationWitness(`rw_${rev.exchangeId}`, attested)
    const kind = { mode: 'same_surface_reuse', revocationKind: rev.kind }
    const arms = { baselineAuthRead: base, revocationEvent: event, postRevokeReplay: replay }
    const all = { ...arms, anonControl: anon }
    const sealed = Object.fromEntries(Object.entries(all).map(([k, w]) => [k, toWitnessed(w)]))
    const downgrade = fresh ? { downgradedRoleControl: toWitnessed(fresh) } : {}
    const input = { ...kind, ...claims, ...sealed, ...downgrade, revocationWitness: witness }
    const ids = idsOf([...Object.values(all), ...(fresh ? [fresh] : [])])
    out.push({ oracle: 'temporal_revocation', arms: ids, input })
  }
}
const kernel = createKernel() // the REAL confirmation kernel facade
export function evaluateKernelCase(c: BoundCase): KernelVerdict {
  const i = c.input as never
  if (c.oracle === 'tenancy_canary') return kernel.evaluateTenancyCanary(i)
  if (c.oracle === 'identity_binding') return kernel.evaluateIdentityBindingOracle(i)
  if (c.oracle === 'dual_principal_binding') return kernel.evaluateDualPrincipalBindingOracle(i)
  return c.oracle === 'step_up_bypass' ? stepUp(i) : revocation(i)
}
