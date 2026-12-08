/**
 * V11-M6A K4 Dual-Principal Binding Witness (`dual_principal_binding`). Pure, sync, fail-closed, zero regex/wordlists.
 * Confirms cross-principal invite-binding (`invite_hijack`) and OAuth state-binding (`oauth_state_swap`) strictly via
 * structural leaf, sequence, credential-atom, and TypedOutcome invariants over host-recorded `EvidenceFactGraph` facts.
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { hasReflectionInRequest } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  foldOutcome,
  outcomeIsAuthDenial,
  outcomeIsClientRejection,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import { extractWireLeafSet, walkJsonLeaves, wireHeaderValues, type WireLeaf } from '../wire-leaves.ts'
import { CRED_HDRS, credAtoms, credKey, pathOnly, reqBody, responseText, serialize } from './identity-binding.ts'

export type DualPrincipalBindingMode = 'invite_hijack' | 'oauth_state_swap'

export interface DualPrincipalBindingClaim {
  readonly mode: DualPrincipalBindingMode
  readonly grantorPrincipal: string
  readonly actorPrincipal: string
  readonly beforeReadExchangeId: string
  readonly afterReadExchangeId: string
  readonly actorIdentityLeaf: string
  readonly actorIdentityLeaves?: readonly string[]
  readonly inviteCreateExchangeId?: string
  readonly recipientLeaf?: string
  readonly redeemExchangeId?: string
  readonly bogusTokenControlExchangeId?: string
  readonly bogusToken?: string
  readonly oauthStartExchangeId?: string
  readonly stateAtom?: string
  readonly callbackExchangeId?: string
  readonly anonCallbackControlExchangeId?: string
}

export interface DualPrincipalBindingInput {
  readonly graph: EvidenceFactGraph
  readonly claim: DualPrincipalBindingClaim
}

export interface DualPrincipalBindingVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'dual_principal_binding'
  readonly mode: DualPrincipalBindingMode | 'unknown'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly grantor: string | null
    readonly actor: string | null
    readonly beforeReadExchangeId: string | null
    readonly afterReadExchangeId: string | null
    readonly actionExchangeId: string | null
    readonly controlExchangeId: string | null
  }
}

const MIN_STATE_LEN = 12
const MIN_RECIPIENT_LEN = 12
const MIN_LEAF_LEN = 6
const MIN_TOKEN_LEN = 4
const CRED_HDR_SET: ReadonlySet<string> = new Set(CRED_HDRS)
const VOLATILE_HDRS: ReadonlySet<string> = new Set([
  'date', 'x-request-id', 'x-correlation-id', 'traceparent', 'tracestate',
  'content-length', 'idempotency-key', 'x-csrf-token', 'x-xsrf-token',
])

type Ctx = {
  mode?: DualPrincipalBindingMode
  grantor?: string | null
  actor?: string | null
  before?: FactExchange | undefined
  after?: FactExchange | undefined
  action?: FactExchange | undefined
  control?: FactExchange | undefined
}

const isRec = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const trimStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const isBodyLeaf = (l: WireLeaf): boolean => l.format !== 'hdr' && l.format !== 'cookie'

function verdict(ok: boolean, rejectedBy: string | null, reason: string, ctx: Ctx = {}): DualPrincipalBindingVerdict {
  return Object.freeze({
    confirmed: ok,
    oracleId: 'dual_principal_binding',
    mode: ctx.mode ?? 'unknown',
    transport: ctx.action?.transport ?? ctx.after?.transport ?? 'unknown',
    rejectedBy,
    reason,
    evidence: Object.freeze({
      grantor: ctx.grantor ?? null,
      actor: ctx.actor ?? null,
      beforeReadExchangeId: ctx.before?.exchangeId ?? null,
      afterReadExchangeId: ctx.after?.exchangeId ?? null,
      actionExchangeId: ctx.action?.exchangeId ?? null,
      controlExchangeId: ctx.control?.exchangeId ?? null,
    }),
  })
}
const reject = (stage: string, reason: string, ctx?: Ctx): DualPrincipalBindingVerdict => verdict(false, stage, reason, ctx)

const isCleanReadOk = (ex: FactExchange): boolean =>
  ex.isReadOperation && outcomeIsOk(foldOutcome(ex)) && !ex.hasTypedDenialError && !ex.isMasked && !ex.isJobStub

const isActionSuccess = (ex: FactExchange): boolean => {
  const o = foldOutcome(ex)
  if (outcomeIsOk(o)) return !ex.hasTypedDenialError && !ex.isJobStub
  return outcomeIsRedirect(o) && o.kind === 'redirect' && o.redirect !== 'auth_sink'
}

const isTokenDenied = (ex: FactExchange): boolean => {
  const o = foldOutcome(ex)
  return outcomeIsClientRejection(o) || (o.kind === 'redirect' && o.redirect === 'auth_sink')
}

const isAnonCallbackDenied = (ex: FactExchange): boolean => {
  const o = foldOutcome(ex)
  return outcomeIsAuthDenial(o) || (o.kind === 'redirect' && o.redirect === 'auth_sink')
}

function stableHeadersSig(ex: FactExchange): string {
  const { values } = wireHeaderValues(ex.requestHeaders)
  const pairs: [string, string][] = []
  for (const [k, list] of values) {
    if (CRED_HDR_SET.has(k) || VOLATILE_HDRS.has(k)) continue
    pairs.push([k, list.join('\u0000')])
  }
  pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return serialize(pairs)
}

const sameReadShape = (a: FactExchange, b: FactExchange): boolean =>
  a.origin === b.origin && a.method === b.method && a.pathAndQuery === b.pathAndQuery
  && a.operationKey === b.operationKey && reqBody(a) === reqBody(b)
  && credKey(a) === credKey(b) && stableHeadersSig(a) === stableHeadersSig(b)

function responseBodyLeaves(ex: FactExchange): { truncated: boolean; leaves: readonly WireLeaf[] } {
  const set = extractWireLeafSet({ body: ex.responseBody, json: ex.responseJson, headers: ex.responseHeaders })
  return { truncated: set.truncated, leaves: set.leaves.filter(isBodyLeaf) }
}

function responseHasBodyLeafValue(ex: FactExchange, needle: string): boolean {
  const set = responseBodyLeaves(ex)
  return set.leaves.some(l => l.value.trim() === needle)
}

function rawResponseBodyText(ex: FactExchange): string {
  return `${ex.responseBody ?? ''}\n${serialize(ex.responseJson)}`
}

function requestSlots(ex: FactExchange): { ok: boolean; slots: Map<string, string> } {
  const slots = new Map<string, string>()
  const segs = pathOnly(ex).split('/').filter(Boolean)
  for (let i = 0; i < segs.length; i++) slots.set(`seg:${i}`, segs[i]!)
  const raw = ex.pathAndQuery.split('#', 1)[0] ?? ''
  const qi = raw.indexOf('?')
  if (qi >= 0) {
    const qCounts = new Map<string, number>()
    for (const [k, v] of new URLSearchParams(raw.slice(qi + 1))) {
      const idx = qCounts.get(k) ?? 0
      qCounts.set(k, idx + 1)
      slots.set(`qry:${k}#${idx}`, v)
    }
  }
  const bodySet = extractWireLeafSet({ body: ex.requestBody, json: ex.requestJson, headers: null })
  if (bodySet.truncated) return { ok: false, slots }
  const bCounts = new Map<string, number>()
  for (const l of bodySet.leaves) {
    if (!isBodyLeaf(l)) continue
    const idx = bCounts.get(l.path) ?? 0
    bCounts.set(l.path, idx + 1)
    slots.set(`${l.path}#${idx}`, l.value)
  }
  return { ok: true, slots }
}

function requestHasLeafValue(ex: FactExchange, needle: string): boolean {
  const { ok, slots } = requestSlots(ex)
  if (!ok) return false
  for (const v of slots.values()) if (v.trim() === needle) return true
  if (ex.requestJson !== undefined) {
    const w = walkJsonLeaves(ex.requestJson)
    if (w.leaves.some(l => l.value.trim() === needle)) return true
  }
  return false
}

function responseContainsAtom(ex: FactExchange, atom: string): boolean {
  if (responseText(ex).includes(atom)) return true
  const locs = wireHeaderValues(ex.responseHeaders).values.get('location') ?? []
  for (const loc of locs) {
    try {
      const u = new URL(loc.trim(), 'http://kovo-local.invalid')
      for (const [, v] of u.searchParams) if (v === atom) return true
      if (u.hash.length > 1) {
        for (const [, v] of new URLSearchParams(u.hash.slice(1))) if (v === atom) return true
      }
    } catch { /* ignore unparseable Location */ }
  }
  return false
}

function credentialsDisjoint(grantorExs: readonly FactExchange[], actorExs: readonly FactExchange[]): boolean {
  const gAtoms = new Set<string>()
  for (const ex of grantorExs) {
    const a = credAtoms(ex)
    if (a.length === 0) return false
    for (const tok of a) gAtoms.add(tok)
  }
  for (const ex of actorExs) {
    const a = credAtoms(ex)
    if (a.length === 0) return false
    if (a.some(tok => gAtoms.has(tok))) return false
  }
  return true
}

function collectActorIdentitySet(
  graph: EvidenceFactGraph,
  actor: string,
  claim: DualPrincipalBindingClaim,
  beforeSeq: number,
): Set<string> {
  const ids = new Set<string>([actor])
  const add = (v: string): void => { const n = v.trim().toLowerCase(); if (n) ids.add(n) }
  add(claim.actorIdentityLeaf)
  if (Array.isArray(claim.actorIdentityLeaves)) for (const x of claim.actorIdentityLeaves) if (typeof x === 'string') add(x)
  for (const m of graph.mintedCanaries) if (m.persona === actor) add(m.value)
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor !== actor) continue
    for (const tok of credAtoms(ex)) add(tok)
    if (ex.seq < beforeSeq) {
      const set = responseBodyLeaves(ex)
      for (const l of set.leaves) if (l.kind === 'string' && l.value.trim().length >= MIN_TOKEN_LEN) add(l.value)
    }
  }
  return ids
}

function matchesActorIdentity(leaf: string, actor: string, actorIds: ReadonlySet<string>): boolean {
  const low = leaf.trim().toLowerCase()
  if (actorIds.has(low)) return true
  const at = low.indexOf('@')
  if (at > 0 && low.slice(0, at) === actor) return true
  return false
}

// Actor A's own request (any slot or header, case-folded, exact leaf) carried the recipient leaf at or before redeem, so A
// asserted that identity itself (profile/email update, signup, or redeem-with-recipient) and owns the address.
function actorAssertedLeaf(graph: EvidenceFactGraph, actor: string, leaf: string, uptoSeq: number): boolean {
  const low = leaf.toLowerCase()
  return graph.exchanges.some(ex => {
    if (ex.canonicalActor !== actor || ex.seq > uptoSeq) return false
    const { ok, slots } = requestSlots(ex)
    if (!ok) return true
    for (const v of slots.values()) if (v.trim().toLowerCase() === low) return true
    for (const list of wireHeaderValues(ex.requestHeaders).values.values()) {
      if (list.some(v => v.trim().toLowerCase() === low)) return true
    }
    return false
  })
}

function actorLeafAttributed(
  graph: EvidenceFactGraph,
  actor: string,
  grantor: string,
  actorLeaf: string,
  beforeSeq: number,
  extraLeaves: readonly string[],
): boolean {
  const mints = graph.mintedCanaries.filter(m => m.value === actorLeaf)
  if (mints.length > 0) return mints.every(m => m.persona === actor)
  const inExtra = extraLeaves.some(x => typeof x === 'string' && x.trim() === actorLeaf)
  const inActorEx = graph.exchanges.some(ex =>
    ex.canonicalActor === actor && (requestHasLeafValue(ex, actorLeaf) || responseHasBodyLeafValue(ex, actorLeaf)))
  const inEarlyGrantor = graph.exchanges.some(ex =>
    ex.canonicalActor === grantor && ex.seq <= beforeSeq
    && (responseHasBodyLeafValue(ex, actorLeaf) || requestHasLeafValue(ex, actorLeaf)))
  return (inExtra || inActorEx) && !inEarlyGrantor
}

function checkPersistedLeaf(
  graph: EvidenceFactGraph,
  grantor: string,
  actor: string,
  before: FactExchange,
  after: FactExchange,
  actorLeaf: string,
  extraLeaves: readonly string[],
  ctx: Ctx,
): DualPrincipalBindingVerdict | null {
  if (!sameReadShape(before, after)) return reject('readback_shape_mismatch', 'beforeRead and afterRead shapes differ', ctx)
  if (!isCleanReadOk(before) || !isCleanReadOk(after)) return reject('readback_not_ok', 'beforeRead or afterRead not clean 2xx', ctx)
  const beforeBody = responseBodyLeaves(before)
  if (beforeBody.truncated) return reject('readback_truncated', 'beforeRead response leaves truncated', ctx)
  if (actorLeaf.length < MIN_LEAF_LEN) return reject('binding_not_persisted', 'actor identity leaf missing or too short', ctx)
  if (beforeBody.leaves.some(l => l.value.trim() === actorLeaf) || rawResponseBodyText(before).includes(actorLeaf)) {
    return reject('binding_not_persisted', 'actor identity leaf already present in beforeRead', ctx)
  }
  if (hasReflectionInRequest(after, actorLeaf) || !responseHasBodyLeafValue(after, actorLeaf)) {
    return reject('binding_not_persisted', 'actor identity leaf absent from afterRead or reflected', ctx)
  }
  if (!actorLeafAttributed(graph, actor, grantor, actorLeaf, before.seq, extraLeaves)) {
    return reject('actor_leaf_unattributed', 'actor identity leaf not attributed to actor', ctx)
  }
  const anonSaw = graph.exchanges.some(ex =>
    ex.isAnonymous && ex.origin === after.origin && outcomeIsOk(foldOutcome(ex)) && responseHasBodyLeafValue(ex, actorLeaf))
  if (anonSaw) return reject('anon_public_veto', 'anonymous response exposes actor identity leaf', ctx)
  return null
}

function windowConfound(
  graph: EvidenceFactGraph,
  grantor: string,
  actor: string,
  before: FactExchange,
  after: FactExchange,
  custody: ReadonlySet<FactExchange>,
  ctx: Ctx,
): DualPrincipalBindingVerdict | null {
  // Only the custody exchanges may mutate inside (beforeRead, afterRead): any other grantor mutation is consent, and any
  // other successful same-origin actor/anonymous mutation is a side channel that could produce the afterRead delta.
  for (const ex of graph.exchanges) {
    if (ex.seq <= before.seq || ex.seq >= after.seq || custody.has(ex) || ex.isReadOperation) continue
    if (ex.canonicalActor === grantor) return reject('grantor_consent_in_window', 'grantor mutated state inside the window', ctx)
    if (ex.canonicalActor !== actor && ex.canonicalActor !== null) {
      return reject('foreign_mutation_in_window', 'third-party mutation inside the binding window', ctx)
    }
    if (ex.origin === after.origin && isActionSuccess(ex)) {
      return reject('actor_side_channel_in_window', 'non-custody actor or anonymous mutation inside the binding window', ctx)
    }
  }
  return null
}

function evaluateInviteHijack(
  graph: EvidenceFactGraph,
  claim: DualPrincipalBindingClaim,
  grantor: string,
  actor: string,
  before: FactExchange,
  after: FactExchange,
): DualPrincipalBindingVerdict {
  const get = (id: unknown): FactExchange | undefined => (typeof id === 'string' ? graph.exchangesById.get(id) : undefined)
  const create = get(claim.inviteCreateExchangeId)
  const redeem = get(claim.redeemExchangeId)
  const bogus = get(claim.bogusTokenControlExchangeId)
  const ctx: Ctx = { mode: 'invite_hijack', grantor, actor, before, after, action: redeem, control: bogus }
  if (!create || !redeem || !bogus) return reject('custody_step_missing', 'inviteCreate, redeem, or bogusControl absent', ctx)
  if (new Set([create, before, redeem, bogus, after]).size !== 5) {
    return reject('custody_step_aliased', 'invite_hijack steps must be 5 distinct exchanges', ctx)
  }
  if (create.canonicalActor !== grantor || before.canonicalActor !== grantor || after.canonicalActor !== grantor) {
    return reject('actor_mismatch', 'inviteCreate/beforeRead/afterRead must belong to grantor', ctx)
  }
  if (redeem.canonicalActor !== actor || bogus.canonicalActor !== actor) {
    return reject('actor_mismatch', 'redeem and bogusControl must belong to actor', ctx)
  }
  if ([before, redeem, bogus, after].some(x => x.origin !== create.origin)) {
    return reject('origin_mismatch', 'all exchanges must share one origin', ctx)
  }
  if (!credentialsDisjoint([create, before, after], [redeem, bogus])) {
    return reject('credential_cross_actor', 'grantor and actor credentials missing or overlapping', ctx)
  }
  if (!(create.seq < redeem.seq && before.seq < redeem.seq && redeem.seq < after.seq)) {
    return reject('custody_out_of_order', 'need inviteCreate/beforeRead < redeem < afterRead', ctx)
  }
  if (create.isReadOperation || !isActionSuccess(create)) {
    return reject('invite_create_not_successful', 'inviteCreate must be a succeeding mutation', ctx)
  }

  // (1) Recipient leaf: non-empty, not any identity leaf of actor A, host-minted non-persona, carried & echoed on create.
  const recip = trimStr(claim.recipientLeaf)
  if (!recip) return reject('invite_unbound_public', 'invite lacks a recipient leaf', ctx)
  const actorIds = collectActorIdentitySet(graph, actor, claim, create.seq)
  if (matchesActorIdentity(recip, actor, actorIds)) {
    return reject('invite_addressed_to_attacker', 'recipient leaf matches an identity leaf of actor A', ctx)
  }
  const recipMints = graph.mintedCanaries.filter(m => m.value === recip)
  if (recipMints.some(m => m.persona === actor) || actorAssertedLeaf(graph, actor, recip, redeem.seq)) {
    return reject('invite_addressed_to_attacker', 'recipient leaf minted for or asserted by actor A', ctx)
  }
  if (recip.length < MIN_RECIPIENT_LEN || recipMints.length !== 1 || recipMints[0]!.persona !== null) {
    return reject('invite_unbound_public', 'recipient leaf must be a unique host-minted non-persona leaf', ctx)
  }
  if (recipMints[0]!.mintExchangeId && recipMints[0]!.mintExchangeId !== create.exchangeId) {
    return reject('invite_unbound_public', 'recipient leaf mint does not match inviteCreate exchange', ctx)
  }
  if (!requestHasLeafValue(create, recip) || !responseHasBodyLeafValue(create, recip)) {
    return reject('invite_unbound_public', 'recipient leaf not carried and echoed in inviteCreate', ctx)
  }

  // (2) Actor redeems invite (2xx/3xx); paired same-shape bogus-token control MUST be denied.
  if (!isActionSuccess(redeem)) return reject('redeem_not_successful', 'redeem did not return 2xx/3xx', ctx)
  if (redeem.method !== bogus.method || redeem.transport !== bogus.transport
    || (redeem.transport !== 'rest' && redeem.operationKey !== bogus.operationKey)
    || credKey(redeem) !== credKey(bogus) || stableHeadersSig(redeem) !== stableHeadersSig(bogus)) {
    return reject('bogus_control_not_paired', 'bogusControl does not match redeem operation/credential/headers', ctx)
  }
  const rSlots = requestSlots(redeem), bSlots = requestSlots(bogus)
  if (!rSlots.ok || !bSlots.ok || rSlots.slots.size !== bSlots.slots.size) {
    return reject('bogus_control_not_paired', 'bogusControl request shape differs from redeem', ctx)
  }
  const diffs: Array<{ rVal: string; bVal: string }> = []
  for (const [k, rv] of rSlots.slots) {
    if (!bSlots.slots.has(k)) return reject('bogus_control_not_paired', 'bogusControl slot keys differ from redeem', ctx)
    const bv = bSlots.slots.get(k)!
    if (rv !== bv) diffs.push({ rVal: rv.trim(), bVal: bv.trim() })
  }
  const rVals = new Set(diffs.map(d => d.rVal)), bVals = new Set(diffs.map(d => d.bVal))
  if (diffs.length === 0 || rVals.size !== 1 || bVals.size !== 1) {
    return reject('bogus_control_not_paired', 'bogusControl must differ from redeem solely at the token value', ctx)
  }
  const redeemTok = diffs[0]!.rVal, bogusTok = diffs[0]!.bVal
  const claimedBogus = trimStr(claim.bogusToken)
  if (redeemTok.length < MIN_TOKEN_LEN || bogusTok.length < Math.min(MIN_LEAF_LEN, redeemTok.length)) {
    return reject('bogus_control_not_paired', 'redeem or bogus token is too short', ctx)
  }
  if (claimedBogus && bogusTok !== claimedBogus) {
    return reject('bogus_control_not_paired', 'bogusControl does not carry claimed bogusToken', ctx)
  }
  if (!responseContainsAtom(create, redeemTok) || responseContainsAtom(create, bogusTok)) {
    return reject('bogus_control_not_paired', 'redeem token must originate in inviteCreate and bogus token must not', ctx)
  }
  if (!isTokenDenied(bogus)) {
    return reject('token_not_validated', 'paired bogus-token control was not denied', ctx)
  }

  // (3) Zero non-custody mutations in the binding window (and no grantor GET carrying the actor/invite artifact).
  const actorLeaf = trimStr(claim.actorIdentityLeaf)
  for (const ex of graph.exchanges) {
    if (ex.seq <= before.seq || ex.seq >= after.seq || ex === create || ex.canonicalActor !== grantor) continue
    const touchesBinding = (actorLeaf.length >= MIN_TOKEN_LEN && hasReflectionInRequest(ex, actorLeaf))
      || hasReflectionInRequest(ex, recip) || hasReflectionInRequest(ex, redeemTok)
    if (touchesBinding) return reject('grantor_consent_in_window', 'grantor acted inside the binding window', ctx)
  }
  const windowErr = windowConfound(graph, grantor, actor, before, after, new Set([create, redeem, bogus]), ctx)
  if (windowErr) return windowErr

  // (4) Persistence: afterRead under G gains A's attributed member leaf absent from beforeRead.
  const persistErr = checkPersistedLeaf(graph, grantor, actor, before, after, actorLeaf, claim.actorIdentityLeaves ?? [], ctx)
  if (persistErr) return persistErr

  return verdict(true, null, 'unbound invite for non-persona recipient redeemed by actor A and persisted under grantor G', ctx)
}

function evaluateOauthStateSwap(
  graph: EvidenceFactGraph,
  claim: DualPrincipalBindingClaim,
  grantor: string,
  actor: string,
  before: FactExchange,
  after: FactExchange,
): DualPrincipalBindingVerdict {
  const get = (id: unknown): FactExchange | undefined => (typeof id === 'string' ? graph.exchangesById.get(id) : undefined)
  const start = get(claim.oauthStartExchangeId)
  const callback = get(claim.callbackExchangeId)
  const anon = get(claim.anonCallbackControlExchangeId)
  const ctx: Ctx = { mode: 'oauth_state_swap', grantor, actor, before, after, action: callback, control: anon }
  if (!start || !callback || !anon) return reject('custody_step_missing', 'oauthStart, callback, or anonControl absent', ctx)
  if (new Set([start, before, callback, anon, after]).size !== 5) {
    return reject('custody_step_aliased', 'oauth_state_swap steps must be 5 distinct exchanges', ctx)
  }
  if (start.canonicalActor !== actor) return reject('actor_mismatch', 'oauthStart must belong to actor', ctx)
  if (before.canonicalActor !== grantor || callback.canonicalActor !== grantor || after.canonicalActor !== grantor) {
    return reject('actor_mismatch', 'beforeRead/callback/afterRead must belong to grantor', ctx)
  }
  if (!anon.isAnonymous || anon.canonicalActor !== null || credAtoms(anon).length > 0) {
    return reject('anon_control_not_anonymous', 'anonCallbackControl must be unauthenticated', ctx)
  }
  if ([before, callback, anon, after].some(x => x.origin !== start.origin)) {
    return reject('origin_mismatch', 'all exchanges must share one origin', ctx)
  }
  if (!credentialsDisjoint([before, callback, after], [start])) {
    return reject('credential_cross_actor', 'grantor and actor credentials missing or overlapping', ctx)
  }
  if (!(start.seq < callback.seq && before.seq < callback.seq && callback.seq < after.seq)) {
    return reject('custody_out_of_order', 'need oauthStart/beforeRead < callback < afterRead', ctx)
  }

  // (1) stateAtom (>= 12 chars) first appears in A's response and NEVER in any G response or prior G request.
  const stateAtom = trimStr(claim.stateAtom)
  if (stateAtom.length < MIN_STATE_LEN) return reject('state_atom_weak', 'stateAtom must be >= 12 chars', ctx)
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === grantor) {
      if (responseContainsAtom(ex, stateAtom)) {
        return reject('state_victim_minted', 'stateAtom appeared in a grantor response', ctx)
      }
      if (ex.seq < callback.seq && hasReflectionInRequest(ex, stateAtom)) {
        return reject('state_victim_minted', 'stateAtom appeared in a prior grantor request', ctx)
      }
    }
    if (ex.seq < start.seq && (responseContainsAtom(ex, stateAtom) || hasReflectionInRequest(ex, stateAtom))) {
      return reject(
        ex.canonicalActor === grantor ? 'state_victim_minted' : 'state_not_first_in_actor_response',
        'stateAtom appeared before actor oauthStart',
        ctx,
      )
    }
    if (ex.canonicalActor !== actor && ex.canonicalActor !== grantor && ex.seq <= callback.seq
      && responseContainsAtom(ex, stateAtom)) {
      return reject('state_not_first_in_actor_response', 'stateAtom emitted to a non-actor principal', ctx)
    }
  }
  if (!responseContainsAtom(start, stateAtom)) {
    return reject('state_victim_minted', 'stateAtom absent from actor oauthStart response', ctx)
  }
  if (hasReflectionInRequest(start, stateAtom)) {
    return reject('state_not_server_minted', 'stateAtom was supplied in oauthStart request', ctx)
  }
  if (!hasReflectionInRequest(callback, stateAtom)) {
    return reject('callback_missing_state', 'grantor callback request does not carry stateAtom', ctx)
  }

  // (2) G callback succeeds (2xx/3xx non-login); anonymous control on same callback is denied/redirected to login.
  if (!isActionSuccess(callback)) return reject('callback_not_successful', 'grantor callback did not succeed', ctx)
  if (anon.method !== callback.method || pathOnly(anon) !== pathOnly(callback) || anon.operationKey !== callback.operationKey) {
    return reject('anon_control_not_paired', 'anonCallbackControl targets a different operation than callback', ctx)
  }
  const cbSlots = requestSlots(callback), anonSlots = requestSlots(anon)
  if (!cbSlots.ok || !anonSlots.ok || cbSlots.slots.size !== anonSlots.slots.size
    || [...cbSlots.slots.keys()].some(k => !anonSlots.slots.has(k))) {
    return reject('anon_control_not_paired', 'anonCallbackControl request shape differs from callback', ctx)
  }
  if (!isAnonCallbackDenied(anon)) {
    return reject('unauthenticated_callback_accepted', 'anonymous callback control was not denied or redirected to login', ctx)
  }

  // (3) Zero non-custody mutations in (beforeRead, afterRead) besides oauthStart/callback/anon control.
  const windowErr = windowConfound(graph, grantor, actor, before, after, new Set([start, callback, anon]), ctx)
  if (windowErr) return windowErr

  // (4) Persistence: G's afterRead gains A's host-minted canary/identity leaf absent from beforeRead.
  const actorLeaf = trimStr(claim.actorIdentityLeaf)
  const persistErr = checkPersistedLeaf(graph, grantor, actor, before, after, actorLeaf, claim.actorIdentityLeaves ?? [], ctx)
  if (persistErr) return persistErr

  return verdict(true, null, 'actor-minted OAuth state linked actor identity leaf into grantor account', ctx)
}

export function evaluateDualPrincipalBindingOracle(input: DualPrincipalBindingInput): DualPrincipalBindingVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim)) {
    return reject('input_malformed', 'need graph and claim')
  }
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'graph integrity failed')
  if (claim.mode !== 'invite_hijack' && claim.mode !== 'oauth_state_swap') {
    return reject('mode_invalid', 'mode must be invite_hijack or oauth_state_swap')
  }
  const grantor = norm(claim.grantorPrincipal), actor = norm(claim.actorPrincipal)
  const ctx: Ctx = { mode: claim.mode, grantor: grantor || null, actor: actor || null }
  if (!grantor || !actor || grantor === actor) {
    return reject('principal_not_distinct', 'grantorPrincipal and actorPrincipal must be distinct', ctx)
  }
  const before = typeof claim.beforeReadExchangeId === 'string' ? graph.exchangesById.get(claim.beforeReadExchangeId) : undefined
  const after = typeof claim.afterReadExchangeId === 'string' ? graph.exchangesById.get(claim.afterReadExchangeId) : undefined
  if (!before || !after) return reject('custody_step_missing', 'beforeRead or afterRead absent', { ...ctx, before, after })
  if (claim.mode === 'invite_hijack') return evaluateInviteHijack(graph, claim, grantor, actor, before, after)
  return evaluateOauthStateSwap(graph, claim, grantor, actor, before, after)
}
