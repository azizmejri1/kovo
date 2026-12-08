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
import {
  artifacts, bindingTargets, CRED_HDRS, credAtoms, credKey, isConsentShaped, isRecon, pathOnly, reqBody, responseText, rotationAttested,
  serialize,
} from './identity-binding.ts'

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
const CRED_SET: ReadonlySet<string> = new Set(CRED_HDRS), NO_SKIP: ReadonlySet<string> = new Set()
/** Role / elevation transitions are consent-shaped here on top of the identity-binding consent vocabulary. */
const ELEVATION_RE = /(?:promot|role|elevat)/
/** Per-request volatile headers excluded from control / readback parity. */
const VOLATILE_HDRS: ReadonlySet<string> = new Set(
  'date x-request-id x-correlation-id traceparent tracestate content-length idempotency-key x-csrf-token x-xsrf-token'.split(' '),
)

type Ctx = {
  attacker?: string; b?: FactExchange | undefined; t?: FactExchange | undefined; n?: FactExchange | undefined
  r?: FactExchange | undefined; rotated?: boolean
}

const isRec = (v: unknown): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v)
const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const sameOp = (a: FactExchange, b: FactExchange): boolean => a.origin === b.origin && a.method === b.method && pathOnly(a) === pathOnly(b)
const sameShape = (a: FactExchange, b: FactExchange): boolean =>
  sameOp(a, b) && a.pathAndQuery === b.pathAndQuery && reqBody(a) === reqBody(b)
const isCleanOk = (ex: FactExchange): boolean =>
  isHttp2xx(ex.status) && ex.semanticOutcome === 'ok' && !ex.hasTypedDenialError && !ex.isMasked && !ex.isJobStub
/** Authorization denial only: a soft-200 error / invalid body is not a denied baseline or control. */
const isDenied = (ex: FactExchange): boolean => isHttpDeniedOrNotFound(ex.status) || ex.hasTypedDenialError
  || (isHttp2xx(ex.status) && (ex.semanticOutcome === 'denied' || ex.semanticOutcome === 'not_found'))
const consentOrElevation = (ex: FactExchange): boolean =>
  isConsentShaped(ex) || ELEVATION_RE.test(pathOnly(ex)) || (!ex.isReadOperation && ELEVATION_RE.test(reqBody(ex).toLowerCase()))
/** Canonical request minus the flawed parameter (key or value) and `skip` headers: N must equal T but for the parameter. */
function requestSig(ex: FactExchange, param: string, skip: ReadonlySet<string>): string {
  const d = param.toLowerCase()
  const keep = ([k, v]: readonly [string, unknown]): boolean => k.toLowerCase() !== d && !(typeof v === 'string' && v.toLowerCase() === d)
  const strip = (v: unknown, depth: number): unknown => depth > 6 ? v : Array.isArray(v) ? v.map(x => strip(x, depth + 1))
    : isRec(v) ? Object.entries(v).filter(keep).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, x]) => [k, strip(x, depth + 1)]) : v
  const pairs = (q: string): string[] => [...new URLSearchParams(q)].filter(keep).map(kv => kv.join('=')).sort()
  const q = ex.pathAndQuery.split('#', 1)[0] ?? '', qi = q.indexOf('?')
  const hdrs = Object.entries(ex.requestHeaders).filter(([k]) => !skip.has(k) && !VOLATILE_HDRS.has(k)).filter(keep).sort()
  return serialize([pathOnly(ex), qi < 0 ? [] : pairs(q.slice(qi + 1)),
    ex.requestJson !== undefined ? strip(ex.requestJson, 0) : pairs(ex.requestBody ?? ''), hdrs])
}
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
  if (!sameShape(b, r) || requestSig(b, '\u0000', CRED_SET) !== requestSig(r, '\u0000', CRED_SET)) {
    return reject('readback_shape_mismatch', 'readback differs from baseline request', ctx)
  }
  if (isCleanOk(b) || !isDenied(b)) return reject('baseline_already_authorized', 'baseline not denied', ctx)
  if (!r.isReadOperation) return reject('readback_not_read', 'readback is not a read', ctx)
  if (!isCleanOk(r)) return reject('readback_not_ok', 'readback not a clean 2xx', ctx)

  // Transition succeeded with the flawed parameter; paired control (same op, without it) failed.
  if (!isHttp2xx(t.status) && !(typeof t.status === 'number' && t.status >= 300 && t.status < 400)) {
    return reject('transition_not_successful', 'transition not 2xx/3xx', ctx)
  }
  if (t.hasTypedDenialError || (isHttp2xx(t.status) && t.semanticOutcome !== 'ok')) {
    return reject('transition_not_successful', 'transition carries a denial or soft-200 error', ctx)
  }
  if (!carriesParam(t, param)) return reject('transition_missing_flawed_parameter', 'transition lacks flawed parameter', ctx)
  if (!sameOp(n, t)) return reject('control_not_paired', 'control is not the same transition', ctx)
  if (carriesParam(n, param)) return reject('control_carries_flawed_parameter', 'control includes flawed parameter', ctx)
  if (isCleanOk(n) || !isDenied(n)) return reject('control_not_denied', 'transition without flawed parameter succeeded', ctx)
  if (requestSig(n, param, NO_SKIP) !== requestSig(t, param, NO_SKIP)) {
    return reject('control_not_paired', 'control differs from transition beyond the flawed parameter', ctx)
  }
  if (credKey(t) !== credKey(b)) return reject('credential_swap_unattested', 'transition not under baseline credential', ctx)

  // Credential custody: R under B's credential or a rotated C' minted verbatim by T and never presented to T.
  const rAtoms = credAtoms(r)
  if (!rAtoms.some(a => a.length >= STRONG_ATOM_LEN)) return reject('credential_weak', 'readback lacks strong credential', ctx)
  const rotated = credKey(b) !== credKey(r)
  ctx = { ...ctx, rotated }
  if (rotated && !rotationAttested(graph, t, r)) {
    return reject('credential_swap_unattested', 'rotated credential not minted fresh by transition', ctx)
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
  // T is the only non-denied attacker state change in the window (no confounding accept / approval link).
  if (graph.exchanges.some(x => x !== t && x.seq > b.seq && x.seq < r.seq && !isRecon(x) && !isDenied(x))) {
    return reject('confounding_transition_in_window', 'another attacker state change between baseline and readback', ctx)
  }
  const onFlow = bindingTargets(graph, attacker, t, null, attacker)
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker || ex.seq >= r.seq || !consentOrElevation(ex)) continue
    if (isRecon(ex) && !onFlow(ex) && !sameOp(ex, t)) continue
    return reject(ex.canonicalActor === null ? 'anon_consent_present' : 'victim_consent_present', 'non-attacker consent', ctx)
  }
  // Zero hand-off: no non-attacker artifact reaches a custody request unless the attacker was issued it first.
  const issued = (a: string, s: number): boolean => graph.exchanges.some(y => y.canonicalActor === attacker && y.seq < s
    && responseText(y).includes(a) && !hasReflectionInRequest(y, a))
  for (const x of graph.exchanges) {
    if (x.canonicalActor === attacker || x.seq >= r.seq) continue
    for (const a of artifacts(x)) {
      if ([t, n, r].some(y => y.seq > x.seq && hasReflectionInRequest(y, a) && !issued(a, y.seq))) {
        return reject('cross_principal_handoff', 'non-attacker artifact handed to a custody step', ctx)
      }
    }
  }
  return verdict(true, null, 'denied baseline became authorized only via the flawed transition parameter', ctx)
}
