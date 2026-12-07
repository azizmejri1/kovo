/**
 * Role-premise operation binding + structural premise coverage (layer `verify`).
 *
 * ONE matcher binds a canonical operation key (`METHOD /path[#opId]`) to a decoded probe per transport, for the live RBAC
 * verifier's host role premises and for the read-only `PolicyOperationIndex` that classifies a premise miss as `op_guarded`
 * (a kernel-bindable role premise is attached: the SAME `role-premise-projection.ts` projection the verifier binds),
 * `op_guarded_unbindable` (a restricting guard is attached but no kernel-bindable premise is, e.g. a weak permission /
 * ownership guard naming no privileged role, or a role premise the projection drops), `op_unguarded` (no restricting guard:
 * authn-only or none) or `op_unbound`. Purely structural: no vocabulary, no caps of its own (bounded by the policy
 * extractor's finite caps).
 */
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../compiler/trace-proof-compiler-types.ts'
import {
  canonicalizePremiseOpKey,
  DYNAMIC_PARAM_SEG_RE,
  kernelBindablePremiseKeys,
  normalizeTemplatePath,
  type PolicyRolePremiseInput,
} from './role-premise-projection.ts'

export { normalizeTemplatePath }
export type PremiseCoverage = 'op_guarded' | 'op_guarded_unbindable' | 'op_unguarded' | 'op_unbound'
/** Canonical operation keys of the run's extracted policy model, split by whether a restricting guard is attached. */
export interface PolicyOperationIndex {
  /** Kernel-bindable role-premise keys (`kernelBindablePremiseKeys`): exactly what the live RBAC verifier can bind. */
  readonly guarded: readonly string[]
  /** Restricted keys (a role premise or a restricting tier lead) with NO kernel-bindable premise (present when non-empty). */
  readonly guardedUnbindable?: readonly string[]
  readonly unguarded: readonly string[]
  /** Subset of `guardedUnbindable`: weak-permission-tier lead keys with no role premise and no stronger restricting lead
   * (present when non-empty). */
  readonly weakPermOnly?: readonly string[]
}
/** Structural subset of the extractor's `PolicyModel` the index consumes. */
export interface PolicyModelOperations {
  readonly rolePremises: readonly PolicyRolePremiseInput[]
  readonly guardLevelLeads: ReadonlyArray<{
    readonly routeHint?: string
    readonly guardStrengthTier: string
  }>
  /** Canonical keys of every route-bound handler extracted with no restricting guard (no deny / ambiguity signal, no
   * unproven named guard, no unresolved imported callee). When present it is the ONE authoritative unguarded set. */
  readonly unguardedOperations?: readonly string[]
}

/** The policy extractor's minted default GraphQL transport path (`policy-schema-premises.ts` `gqlOperationHint`). */
export const GRAPHQL_PLACEHOLDER_PATH = '/graphql'
/** Guard tiers that carry no restricting guard (the handler is reachable by any authenticated / anonymous caller). */
const UNRESTRICTED_TIERS: ReadonlySet<string> = new Set(['none', 'authn_only'])
/** The extractor's guard tier for a restricting guard that names no privileged role (`policy-model-extractor.ts`). */
const WEAK_PERM_TIER = 'weak_perm'
/** tRPC carries queries on `GET` and mutations on `POST`; the procedure path alone identifies the RPC. */
const TRPC_WIRE_METHODS: ReadonlySet<string> = new Set(['GET', 'POST'])
/** Method parity of a tRPC operation key against a probe: `ANY`, the same method, or either tRPC wire method. */
export const trpcMethodParity = (keyMethod: string, probeMethod: string): boolean =>
  keyMethod === 'ANY' ||
  keyMethod === probeMethod ||
  (TRPC_WIRE_METHODS.has(keyMethod) && TRPC_WIRE_METHODS.has(probeMethod))

/** Concrete id-shaped value: digit-bearing, not a `v1` / `v2.1` version tag (the kernel's lattice-subject shape, no vocabulary). */
export function isConcreteIdValue(v: string): boolean {
  return /\d/.test(v) && !/^v\d+(?:\.\d+)*$/i.test(v)
}
/** A `:id` premise segment binds only dynamic/ID-shaped probe segments (digit-bearing, non-version), never static nouns. */
const idLikeSeg = (seg: string): boolean =>
  seg === ':id' || DYNAMIC_PARAM_SEG_RE.test(seg) || isConcreteIdValue(seg)
/** GraphQL endpoint binder: the minted placeholder path binds any GraphQL endpoint (on operation id); any other path binds exactly. */
export const graphqlEndpointBinds = (premisePath: string, probePath: string): boolean =>
  premisePath === GRAPHQL_PLACEHOLDER_PATH || premisePath === probePath

function trpcProcMatches(pProc: string, probeProc: string, hintRes?: string): boolean {
  if (pProc === probeProc || probeProc.endsWith(`.${pProc}`)) return true
  const tok = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]/g, '')
  const split = (s: string) => {
    const i = s.lastIndexOf('.')
    return i >= 0 ? { r: tok(s.slice(0, i)), l: tok(s.slice(i + 1)) } : { r: '', l: tok(s) }
  }
  const p = split(pProc),
    q = split(probeProc),
    pR = p.r || tok(hintRes ?? '')
  if (!p.l || !q.l || (!q.r && pR)) return false
  if (pR && q.r && pR !== q.r && !q.r.endsWith(pR) && !pR.endsWith(q.r)) return false
  if (p.l === q.l) return pR === q.r || (!p.r && !q.r)
  const r = q.r || pR
  if (!r) return false
  const strip = (leaf: string): string => {
    const stem = r.endsWith('s') && r.length > 3 ? r.slice(0, -1) : r
    for (const t of [r, stem]) {
      if (t.length >= 2 && leaf.includes(t)) {
        const out = leaf.replace(t, '')
        if (out) return out
      }
    }
    return leaf
  }
  return strip(p.l) === strip(q.l)
}

/** Every match binds the full operation identity per transport (REST path template, multiplexed / RPC opId), so a caller
 * may re-key a hit onto the probe; a bare-path key never covers a multiplexed endpoint. `hintRes` scopes a bare tRPC leaf. */
export function operationKeyMatchesProbe(
  operationKey: string,
  probeReq: DecodedRequest,
  hintRes?: string,
): boolean {
  if (operationKey === probeReq.operationKey) return true
  const raw = operationKey.trim()
  if (probeReq.transport === 'graphql') {
    const m = /^(?:POST|GET|ANY)\s+(\/[^#\s]+)#(.+)$/i.exec(raw)
    if (!m || !graphqlEndpointBinds(normalizeTemplatePath(m[1]!), probeReq.key.pathTemplate))
      return false
    const frag = m[2]!.trim()
    if (frag === probeReq.opId) return true
    if (frag.startsWith('gql:')) return false
    const opMatch = /^gql:(?:query|mutation|subscription):([^,]+)$/.exec(probeReq.opId)
    return opMatch !== null && opMatch[1]!.toLowerCase() === frag.toLowerCase()
  }
  if (probeReq.transport === 'next-action') {
    // C21: the action id binds regardless of the concrete (dynamic / locale) page prefix
    const m =
      /^(?:(GET|POST|ANY)\s+(?:\/[^\s#]*)?#|(?:\/[^\s#]*)?#?)next-action:([0-9a-z_-]+)$/i.exec(raw)
    const method = m?.[1]?.toUpperCase()
    const methodOk = !method || method === 'ANY' || method === probeReq.key.method
    return m !== null && methodOk && `next-action:${m[2]!.toLowerCase()}` === probeReq.opId
  }
  if (probeReq.transport === 'trpc') {
    if (probeReq.isBatch && (probeReq.subOperations?.length ?? 0) !== 1) return false
    const probeProc = (probeReq.isBatch ? probeReq.subOperations![0]! : probeReq.opId).replace(
      /^trpc:/,
      '',
    )
    const m = /^(?:(GET|POST|ANY)\s+)?(?:\/[^?\s]*\/trpc\/|trpc:)([^\s?#]+)$/i.exec(raw)
    if (!m) return false
    const pMethod = m[1]?.toUpperCase(),
      pProc = m[2]!.trim()
    if (pMethod && !trpcMethodParity(pMethod, probeReq.key.method)) return false
    return trpcProcMatches(pProc, probeProc, hintRes)
  }
  if (probeReq.transport === 'jsonrpc' || probeReq.transport === 'ws') {
    // multiplexed: only `METHOD /path#<opId>` binds, never a bare path
    const m = /^(GET|POST|WS|ANY)\s+(\/[^#\s]*)#(.+)$/i.exec(raw),
      pm = m?.[1]!.toUpperCase()
    const methodOk =
      pm === 'ANY' || pm === probeReq.key.method || (pm === 'WS' && probeReq.transport === 'ws')
    return (
      m !== null &&
      methodOk &&
      normalizeTemplatePath(m[2]!) === probeReq.key.pathTemplate &&
      m[3]!.trim() === probeReq.opId
    )
  }
  if (probeReq.transport !== 'rest') return false
  const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\/[^\s#?]*)$/i.exec(raw)
  if (!m) return false
  const pMethod = m[1]!.toUpperCase()
  if (pMethod !== 'ANY' && pMethod !== probeReq.key.method) return false
  const pSegs = normalizeTemplatePath(m[2]!).split('/').filter(Boolean)
  const qSegs = probeReq.key.pathTemplate.split('/').filter(Boolean)
  return (
    pSegs.length === qSegs.length &&
    pSegs.every((s, i) => s === qSegs[i] || (s === ':id' && idLikeSeg(qSegs[i]!)))
  )
}

export const premiseMatchesProbe = (p: IntraTenantRolePremise, probeReq: DecodedRequest): boolean =>
  operationKeyMatchesProbe(
    p.operationKey,
    probeReq,
    p.kind === 'whitebox_guard' ? p.symbol : undefined,
  )

/** Read-only operation index of one extracted policy model. `guarded` is STRICTLY the kernel-bindable role-premise keys of the
 * shared projection; every other restricted key (an unbindable role premise, a weak-permission / ownership / role tier lead
 * without a bindable premise) is `guardedUnbindable`. Route-bound handlers whose guard tier carries no restricting guard are
 * unguarded (restricted always wins). The unguarded side is the extractor's `unguardedOperations` (which also covers
 * unguarded plain reads that are never tier leads and already drops unproven named guards / unresolved imported callees); a
 * model without it falls back to unrestricted-tier leads. A tier lead is never unguarded on its own when that list is present
 * (fail closed: it stays `op_unbound`). */
export function buildPolicyOperationIndex(
  model: PolicyModelOperations | null | undefined,
): PolicyOperationIndex {
  if (!model) return { guarded: [], unguarded: [] }
  const bindable = new Set(kernelBindablePremiseKeys(model.rolePremises)),
    premised = new Set(model.rolePremises.map(p => p.operationHint.trim()).filter(Boolean)),
    restricted = new Set(premised),
    unguarded = new Set<string>(),
    weak = new Set<string>(),
    stronger = new Set<string>()
  for (const lead of model.guardLevelLeads) {
    const key = lead.routeHint?.trim()
    if (!key) continue
    const unrestricted = UNRESTRICTED_TIERS.has(lead.guardStrengthTier)
    if (!unrestricted) restricted.add(key)
    else if (!model.unguardedOperations) unguarded.add(key)
    if (lead.guardStrengthTier === WEAK_PERM_TIER) weak.add(key)
    else if (!unrestricted) stronger.add(key)
  }
  const isBindable = (k: string): boolean => bindable.has(canonicalizePremiseOpKey(k))
  // Weak-only = guarded STRICTLY by weak permission guards: no role premise and no stronger restricting lead on the key.
  const weakOnly = [...weak].filter(k => !premised.has(k) && !stronger.has(k) && !isBindable(k))
  const unbindable = [...restricted].filter(k => !isBindable(k))
  for (const op of model.unguardedOperations ?? []) if (op.trim()) unguarded.add(op.trim())
  return {
    guarded: [...bindable],
    ...(unbindable.length > 0 ? { guardedUnbindable: unbindable } : {}),
    unguarded: [...unguarded].filter(k => !restricted.has(k) && !isBindable(k)),
    ...(weakOnly.length > 0 ? { weakPermOnly: weakOnly } : {}),
  }
}

/** Structural coverage of one probe: a kernel-bindable premise wins, then any restricting guard (fail-closed over
 * unguarded); nothing binding is `op_unbound`. */
export function classifyPremiseCoverage(
  probeReq: DecodedRequest,
  policyIndex: PolicyOperationIndex | null | undefined,
): PremiseCoverage {
  if (!policyIndex) return 'op_unbound'
  const binds = (k: string): boolean => operationKeyMatchesProbe(k, probeReq)
  if (policyIndex.guarded.some(binds)) return 'op_guarded'
  if ((policyIndex.guardedUnbindable ?? []).some(binds)) return 'op_guarded_unbindable'
  return policyIndex.unguarded.some(binds) ? 'op_unguarded' : 'op_unbound'
}

/** The structural request shape a recorded host exchange carries (wire request, never LLM-supplied). */
export type RecordedRequestShape = Pick<
  RecordedRequestExchange,
  'origin' | 'method' | 'pathAndQuery' | 'requestHeaders' | 'requestBody'
>
/** Decode one recorded host exchange into its Operation IR request (the ONE decode every exchange classifier shares). */
export function decodeRecordedRequest(ex: RecordedRequestShape): DecodedRequest {
  const [path = '/', query] = ex.pathAndQuery.split(/\?(.*)/s, 2)
  return decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path,
    ...(query ? { query: Object.fromEntries(new URLSearchParams(query)) } : {}),
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
  })
}

/** `classifyPremiseCoverage` over a recorded host exchange (wire request decoded host-side, never LLM-supplied). */
export function classifyExchangePremiseCoverage(
  ex: RecordedRequestShape,
  policyIndex: PolicyOperationIndex | null | undefined,
): PremiseCoverage {
  return classifyPremiseCoverage(decodeRecordedRequest(ex), policyIndex)
}
