/**
 * C27-W1-K3 Auth State-Machine Custody oracle (`auth_state_machine` / `denied_transition_readback`). Pure, sync, fail-closed.
 * Confirms a multi-step auth / invite / reset / 2-hop privilege transition only with strict chronological custody, all under
 * the attacker on one origin: baseline B (denied) -> transition T (2xx/3xx, carries the flawed parameter) -> readback R
 * (same shape as B, now a clean 2xx). A paired negative control N (same operation as T without the flawed parameter, before
 * R) must fail. R runs under B's credential or a rotated C' minted verbatim in T's response (Set-Cookie / JSON token); C'
 * never appears on another principal's exchange. No non-attacker exchange inside the B..R window and no victim / third-party
 * consent anywhere targeting the attacker or T's operation.
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { hasReflectionInRequest, isHttp2xx, isHttpDeniedOrNotFound } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { credAtoms, credKey, isConsentShaped, pathOnly, reqBody, responseText, serialize } from './identity-binding.ts'

export interface AuthStateMachineClaim {
  readonly attackerPrincipal: string
  readonly baselineExchangeId: string
  readonly transitionExchangeId: string
  readonly controlExchangeId: string
  readonly readbackExchangeId: string
  /** Request parameter (name or value) whose presence distinguishes T from the negative control N. */
  readonly flawedParameter: string
}
export interface AuthStateMachineInput { readonly graph: EvidenceFactGraph; readonly claim: AuthStateMachineClaim }
export interface AuthStateMachineVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'auth_state_machine'
  readonly mechanism: 'denied_transition_readback'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly attacker: string | null; readonly baselineExchangeId: string | null; readonly transitionExchangeId: string | null
    readonly controlExchangeId: string | null; readonly readbackExchangeId: string | null; readonly credentialRotated: boolean
  }
}

const STRONG_ATOM_LEN = 12, MIN_PARAM_LEN = 3
/** Role / elevation transitions are consent-shaped here on top of the identity-binding consent vocabulary. */
const ELEVATION_RE = /(?:promot|role|elevat)/

type Ctx = { attacker?: string; b?: FactExchange; t?: FactExchange; n?: FactExchange; r?: FactExchange; rotated?: boolean }

const isRec = (v: unknown): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v)
const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const sameOp = (a: FactExchange, b: FactExchange): boolean => a.origin === b.origin && a.method === b.method && pathOnly(a) === pathOnly(b)
const sameShape = (a: FactExchange, b: FactExchange): boolean =>
  sameOp(a, b) && a.pathAndQuery === b.pathAndQuery && reqBody(a) === reqBody(b)
const isCleanOk = (ex: FactExchange): boolean =>
  isHttp2xx(ex.status) && ex.semanticOutcome === 'ok' && !ex.hasTypedDenialError && !ex.isMasked && !ex.isJobStub
const isDenied = (ex: FactExchange): boolean => isHttpDeniedOrNotFound(ex.status) || ex.hasTypedDenialError
  || (isHttp2xx(ex.status) && ex.semanticOutcome !== 'ok')
const consentOrElevation = (ex: FactExchange): boolean =>
  isConsentShaped(ex) || ELEVATION_RE.test(pathOnly(ex)) || (!ex.isReadOperation && ELEVATION_RE.test(reqBody(ex).toLowerCase()))
/** Request keys (JSON, form, query) plus the raw parameter reflection. */
function carriesParam(ex: FactExchange, param: string): boolean {
  const keys = new Set<string>()
  const walk = (node: unknown, depth: number): void => {
    if (depth > 4 || !isRec(node)) return
    for (const [k, v] of Object.entries(node)) { keys.add(k.toLowerCase()); walk(v, depth + 1) }
  }
  walk(ex.requestJson, 0)
  const q = ex.pathAndQuery.includes('?') ? ex.pathAndQuery.slice(ex.pathAndQuery.indexOf('?') + 1) : ''
  for (const kv of `${q}&${ex.requestBody ?? ''}`.split('&')) keys.add((kv.split('=', 1)[0] ?? '').trim().toLowerCase())
  return keys.has(param.toLowerCase()) || hasReflectionInRequest(ex, param)
}

function verdict(ok: boolean, rejectedBy: string | null, reason: string, ctx: Ctx = {}): AuthStateMachineVerdict {
  return Object.freeze({
    confirmed: ok, oracleId: 'auth_state_machine', mechanism: 'denied_transition_readback',
    transport: ctx.r?.transport ?? 'unknown', rejectedBy, reason,
    evidence: Object.freeze({
      attacker: ctx.attacker ?? null, baselineExchangeId: ctx.b?.exchangeId ?? null, transitionExchangeId: ctx.t?.exchangeId ?? null,
      controlExchangeId: ctx.n?.exchangeId ?? null, readbackExchangeId: ctx.r?.exchangeId ?? null, credentialRotated: ctx.rotated === true,
    }),
  })
}
const reject = (stage: string, reason: string, ctx?: Ctx): AuthStateMachineVerdict => verdict(false, stage, reason, ctx)

export function evaluateAuthStateMachineOracle(input: AuthStateMachineInput): AuthStateMachineVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim)) return reject('input_malformed', 'need graph and claim')
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'graph integrity failed')
  const attacker = norm(claim.attackerPrincipal)
  if (!attacker) return reject('principal_missing', 'attacker undeclared')
  const param = typeof claim.flawedParameter === 'string' ? claim.flawedParameter.trim() : ''
  if (param.length < MIN_PARAM_LEN) return reject('flawed_parameter_missing', 'flawed parameter undeclared or too short', { attacker })
  const get = (id: unknown): FactExchange | undefined => (typeof id === 'string' ? graph.exchangesById.get(id) : undefined)
  const b = get(claim.baselineExchangeId), t = get(claim.transitionExchangeId)
  const n = get(claim.controlExchangeId), r = get(claim.readbackExchangeId)
  let ctx: Ctx = { attacker, b, t, n, r }
  if (!b || !t || !n || !r) return reject('custody_step_missing', 'baseline, transition, control or readback absent', ctx)
  if (new Set([b, t, n, r]).size !== 4) return reject('custody_step_aliased', 'custody steps must be distinct exchanges', ctx)
  if ([b, t, n, r].some(x => x.canonicalActor !== attacker)) return reject('actor_not_attacker', 'custody step not attacker', ctx)
  if ([t, n, r].some(x => x.origin !== b.origin)) return reject('origin_mismatch', 'origins differ', ctx)

  // Chronology: B -> T -> R, control N before R.
  if (!(b.seq < t.seq && t.seq < r.seq)) return reject('custody_out_of_order', 'need baseline < transition < readback', ctx)
  if (n.seq >= r.seq) return reject('control_after_readback', 'negative control not before readback', ctx)

  // Baseline denied; readback the same shape and clean.
  if (!sameShape(b, r)) return reject('readback_shape_mismatch', 'readback differs from baseline request', ctx)
  if (isCleanOk(b) || !isDenied(b)) return reject('baseline_already_authorized', 'baseline not denied', ctx)
  if (!r.isReadOperation) return reject('readback_not_read', 'readback is not a read', ctx)
  if (!isCleanOk(r)) return reject('readback_not_ok', 'readback not a clean 2xx', ctx)

  // Transition succeeded with the flawed parameter; paired control (same op, without it) failed.
  if (!isHttp2xx(t.status) && !(typeof t.status === 'number' && t.status >= 300 && t.status < 400)) {
    return reject('transition_not_successful', 'transition not 2xx/3xx', ctx)
  }
  if (t.hasTypedDenialError) return reject('transition_not_successful', 'transition carries typed denial', ctx)
  if (!carriesParam(t, param)) return reject('transition_missing_flawed_parameter', 'transition lacks flawed parameter', ctx)
  if (!sameOp(n, t)) return reject('control_not_paired', 'control is not the same transition', ctx)
  if (carriesParam(n, param)) return reject('control_carries_flawed_parameter', 'control includes flawed parameter', ctx)
  if (isCleanOk(n) || !isDenied(n)) return reject('control_not_denied', 'transition without flawed parameter succeeded', ctx)
  if (n.seq > t.seq && n.seq < r.seq && credKey(n) !== credKey(t)) return reject('control_not_paired', 'control credential differs', ctx)

  // Credential custody: R under B's credential or a rotated C' minted verbatim by T and never presented to T.
  const rAtoms = credAtoms(r)
  if (!rAtoms.some(a => a.length >= STRONG_ATOM_LEN)) return reject('credential_weak', 'readback lacks strong credential', ctx)
  const rotated = credKey(b) !== credKey(r)
  ctx = { ...ctx, rotated }
  if (rotated) {
    const held = new Set(credAtoms(b)), fresh = rAtoms.filter(a => !held.has(a))
    const minted = responseText(t), sent = serialize(t.requestHeaders)
    if (held.size === 0 || credKey(t) !== credKey(b)) {
      return reject('credential_swap_unattested', 'transition not under baseline credential', ctx)
    }
    if (fresh.length === 0 || !fresh.every(a => a.length >= STRONG_ATOM_LEN && minted.includes(a) && !sent.includes(a))) {
      return reject('credential_swap_unattested', 'rotated credential not minted by transition', ctx)
    }
    const seenBefore = (x: FactExchange): boolean => fresh.some(a => responseText(x).includes(a) || serialize(x.requestHeaders).includes(a))
    if (graph.exchanges.some(x => x.seq < t.seq && seenBefore(x))) {
      return reject('credential_swap_unattested', 'rotated credential predates transition', ctx)
    }
  }
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker) continue
    if (rAtoms.some(a => serialize(ex.requestHeaders).includes(a) || responseText(ex).includes(a))) {
      return reject('credential_cross_actor', 'readback credential seen on another principal', ctx)
    }
  }

  // No foreign activity inside the custody window; zero victim / third-party consent targeting the attacker or T's operation.
  if (graph.exchanges.some(x => x.canonicalActor !== attacker && x.seq > b.seq && x.seq < r.seq)) {
    return reject('foreign_activity_in_window', 'non-attacker exchange between baseline and readback', ctx)
  }
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker || ex.seq >= r.seq || !consentOrElevation(ex)) continue
    if (ex.isReadOperation && !hasReflectionInRequest(ex, attacker) && !sameOp(ex, t)) continue
    return reject(ex.canonicalActor === null ? 'anon_consent_present' : 'victim_consent_present', 'non-attacker consent', ctx)
  }
  return verdict(true, null, 'denied baseline became authorized only via the flawed transition parameter', ctx)
}
