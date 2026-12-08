/**
 * Recall v11 — protocol-neutral before/after readback planning for host control auto-choreography of state-changing
 * probes (folded from the retired v10 tool-side `engine/verify-auto-choreograph.ts`). The planner only selects WHICH
 * read operation brackets a mutation probe and binds a fresh host marker into the probe's free-text slot through the
 * `BidirectionalSlotCodec`; the untouched confirmation kernel still decides every verdict.
 */
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { ExperimentArm } from '../adjudicator/transcript-adjudicator.ts'
import { decodeProtocolResponse, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { BidirectionalSlotCodec } from '../../protocol/slot-codec.ts'
import { parseJsonSafe } from '../adjudicator/v11-claim-adjudicator.ts'
import {
  basePathOf,
  decodeFact,
  HOST_MARKER_GLOBAL_RE,
  norm,
  parentPathOf,
  requestFromFact,
  sanitizeReplayHeaders,
  type ChoreographRequest,
  type PersonaRoleContext,
} from './choreograph-primitives.ts'

const ID_SLOT_NAME_RE = /^(?:id|[a-z][a-zA-Z0-9]*Id|[a-z][a-z0-9_]*_id)$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const ISO_DATE_RE =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/
const URI_RE = /^[a-z][a-z0-9+.-]*:\/\//i
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const SCALAR_LITERAL_RE = /^(?:\d+(?:\.\d+)?|true|false)$/i
const DIGIT_ID_SEG_RE = /(?:^\d+$|[0-9a-f]{8}-[0-9a-f]{4}|[0-9]{2,}|^:[A-Za-z_]|^\{[^}]+\}$)/i
const VERSION_SEG_RE = /^v\d+$/i
/** Benign field-only PATCH readback value (never a privilege-bearing field). */
const BENIGN_READBACK_VALUE = 'kovo_qa_readback'
// kovo-cap: physical:CHOREO_UNLOCK_CANDIDATES — bounds pre-probe denied reads tried per bracket inside MAX_CONTROL_CHOREOGRAPHY_EXCHANGES.
const MAX_UNLOCK_CANDIDATES = 2
const SLOT_CODEC = new BidirectionalSlotCodec()

const isWireFormatScalar = (v: string): boolean => {
  const t = v.trim()
  return (
    UUID_RE.test(t) ||
    ISO_DATE_RE.test(t) ||
    URI_RE.test(t) ||
    EMAIL_RE.test(t) ||
    SCALAR_LITERAL_RE.test(t)
  )
}

const isEntityIdSeg = (seg: string): boolean =>
  DIGIT_ID_SEG_RE.test(seg) && !VERSION_SEG_RE.test(seg)

/** A path with no target-entity id segment acts on the caller's own state rather than another user's record. */
export function isSelfScopedEnumPath(path: string): boolean {
  return !basePathOf(path).split('/').filter(Boolean).some(isEntityIdSeg)
}

export interface MutationReadbackPlan {
  readonly primary: ChoreographRequest
  readonly alt: ChoreographRequest | null
}
/** One way to bracket a mutation probe: the pre-probe read must be `ok` (state readback) or `denied` (capability unlock). */
export interface ReadbackStrategy {
  readonly label: string
  readonly afterLabel: string
  readonly actor: 'readback' | 'probe'
  readonly expect: 'ok' | 'denied'
  readonly req: ChoreographRequest
  readonly unlock: boolean
}

/** Same-origin read operation whose decoded response is a semantic success (never an HTTP 200 GraphQL/tRPC error envelope). */
function isOkReadFact(f: HostExchangeFact, originLc: string): boolean {
  if (norm(f.origin) !== originLc) return false
  const dec = decodeFact(f)
  if (!dec.isReadOperation) return false
  return (
    decodeProtocolResponse(dec, {
      status: f.status ?? 0,
      headers: f.responseHeaders ?? {},
      ...(f.rawResponseBody !== null ? { body: f.rawResponseBody } : {}),
    }).outcome === 'ok'
  )
}

/** True when the fact log already brackets the mutation probe with a prior ok read and a later read on the same origin. */
export function hasReadbackBracket(factLog: HostFactLog, termFact: HostExchangeFact): boolean {
  const originLc = norm(termFact.origin),
    facts = factLog.orderedExchanges()
  return (
    facts.some(f => f.seq < termFact.seq && isOkReadFact(f, originLc)) &&
    facts.some(
      f => f.seq > termFact.seq && norm(f.origin) === originLc && decodeFact(f).isReadOperation,
    )
  )
}

/**
 * Resolve the read operation that brackets a mutation probe: a recorded ok read of the exact / parent REST resource, else a
 * recorded same-transport (then any) ok read for GraphQL / tRPC / JSON-RPC, else a structural REST GET. Returns null when a
 * non-REST mutation has no recorded read (never blindly GETs a mutation endpoint).
 */
export function resolveMutationReadbackPlan(
  factLog: HostFactLog,
  termFact: HostExchangeFact,
  termDecoded: DecodedRequest,
  stripHeaders?: ReadonlySet<string>,
): MutationReadbackPlan | null {
  const originLc = norm(termFact.origin),
    exact = basePathOf(termFact.pathAndQuery),
    parent = parentPathOf(exact)
  const getHeaders = sanitizeReplayHeaders(termFact.requestHeaders, 'GET', false, stripHeaders)
  const mkGet = (path: string): ChoreographRequest => ({
    role: 'before_readback',
    origin: termFact.origin,
    method: 'GET',
    path,
    headers: getHeaders,
  })
  const reads = factLog
    .orderedExchanges()
    .filter(f => f.exchangeId !== termFact.exchangeId && isOkReadFact(f, originLc))
    .reverse()
  const restGet = (p: string): HostExchangeFact | undefined =>
    reads.find(f => f.method.toUpperCase() === 'GET' && basePathOf(f.pathAndQuery) === p)
  const exactGet = restGet(exact)
  if (exactGet) return { primary: mkGet(exactGet.pathAndQuery), alt: parent ? mkGet(parent) : null }
  const parentGet = parent ? restGet(parent) : undefined
  if (parentGet) return { primary: mkGet(parentGet.pathAndQuery), alt: mkGet(exact) }
  if (termDecoded.transport !== 'rest') {
    const read = reads.find(f => decodeFact(f).transport === termDecoded.transport) ?? reads[0]
    if (read)
      return {
        primary: requestFromFact(read, 'before_readback', true, true, stripHeaders),
        alt: null,
      }
    return termDecoded.transport === 'next-action'
      ? { primary: mkGet(exact), alt: parent ? mkGet(parent) : null }
      : null
  }
  const segs = exact.split('/').filter(Boolean)
  const parentIsEntityId = segs.length >= 2 && isEntityIdSeg(segs[segs.length - 2]!)
  if (parentIsEntityId && parent) return { primary: mkGet(parent), alt: mkGet(exact) }
  return { primary: mkGet(exact), alt: parent ? mkGet(parent) : null }
}

/** Collect keys and plain-string keys observed in the pre-probe readback response (bounded depth, zero field-name guesses). */
function collectReadbackKeys(
  node: unknown,
  allKeys: Set<string>,
  plainStringKeys: string[],
  depth = 0,
): void {
  if (depth > 6 || node === null || node === undefined || typeof node !== 'object') return
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length && i < 8; i += 1) {
      collectReadbackKeys(node[i], allKeys, plainStringKeys, depth + 1)
    }
    return
  }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    allKeys.add(k)
    if (
      depth === 0 &&
      typeof v === 'string' &&
      !ID_SLOT_NAME_RE.test(k) &&
      !isWireFormatScalar(v)
    ) {
      plainStringKeys.push(k)
    } else if (v && typeof v === 'object') {
      collectReadbackKeys(v, allKeys, plainStringKeys, depth + 1)
    }
  }
}

export interface BindFreshMarkerOptions {
  readonly originalBody?: string
  readonly beforeReadbackJson?: unknown
  readonly protectedValues?: ReadonlySet<string>
}

/**
 * Bind a fresh host marker into the probe body structurally (zero English field-name regex): an existing host marker is
 * replaced in place, else a mutable plain-string SlotTree body leaf (excluding ID/FK slots, protocol controls, protected
 * tenant/role/entity values, and strict wire-format scalars) is patched — preferring a key observed in `beforeReadbackJson` —
 * else a JSON object body gains one readback-observed (or `'marker'`) key.
 */
export function bindFreshMarker(
  req: ChoreographRequest,
  marker: string,
  opts: BindFreshMarkerOptions = {},
): ChoreographRequest {
  if (req.body === undefined) return req
  const replaced = req.body.replace(HOST_MARKER_GLOBAL_RE, marker)
  if (replaced !== req.body) return { ...req, body: replaced }
  const tree = SLOT_CODEC.decode({
    method: req.method,
    path: req.path,
    ...(req.headers ? { headers: req.headers } : {}),
    body: req.body,
  })
  const protectedVals = opts.protectedValues
  const pathEntityIds = new Set(
    basePathOf(req.path).split('/').filter(Boolean).filter(isEntityIdSeg).map(norm),
  )
  // Slots perturbed for uniqueness (conflict retry) keep their fresh value: only slots carrying the original probe value are bindable.
  const leaves = tree.leaves.filter(
    l =>
      l.location === 'body' &&
      l.mutable &&
      l.meta?.protocolControl !== true &&
      typeof l.value === 'string' &&
      !ID_SLOT_NAME_RE.test(l.name) &&
      !isWireFormatScalar(l.value) &&
      !pathEntityIds.has(norm(l.value)) &&
      !(protectedVals && protectedVals.has(norm(l.value))) &&
      (opts.originalBody === undefined ||
        opts.originalBody.includes(JSON.stringify(l.value).slice(1, -1))),
  )
  const readbackKeys = new Set<string>()
  const readbackPlainKeys: string[] = []
  if (opts.beforeReadbackJson !== undefined) {
    collectReadbackKeys(opts.beforeReadbackJson, readbackKeys, readbackPlainKeys)
  }
  const chosen = leaves.find(l => readbackKeys.has(l.name)) ?? leaves[0]
  if (chosen) {
    const enc = SLOT_CODEC.encode(SLOT_CODEC.patchSlot(tree, chosen.path, marker))
    return enc.body !== undefined ? { ...req, body: enc.body } : req
  }
  const parsed = parseJsonSafe(req.body)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return req
  const fallbackKey = readbackPlainKeys[0] ?? 'marker'
  return {
    ...req,
    body: JSON.stringify({
      ...(parsed as Record<string, unknown>),
      [fallbackKey]: marker,
    }),
  }
}

/** DELETE / role-change probes need their anon denial ordered BEFORE the probe (after the before-readback). */
export function needsAnonBeforeProbe(
  probe: ChoreographRequest,
  roleCtx: PersonaRoleContext,
): boolean {
  return probe.method.toUpperCase() === 'DELETE' || isEnumRoleBody(probe, roleCtx)
}

const matchingRoleLeaves = (req: ChoreographRequest, values: ReadonlySet<string>) =>
  req.body === undefined || values.size === 0
    ? []
    : SLOT_CODEC.decode({
        method: req.method,
        path: req.path,
        ...(req.headers ? { headers: req.headers } : {}),
        body: req.body,
      }).leaves.filter(
        l =>
          l.location === 'body' &&
          l.mutable &&
          typeof l.value === 'string' &&
          values.has(norm(l.value)),
      )

/** True when ANY mutable body string leaf carries a higher-privilege peer's actual role/privilege value (zero key/path regex). */
export function isEnumRoleBody(req: ChoreographRequest, roleCtx: PersonaRoleContext): boolean {
  return matchingRoleLeaves(req, roleCtx.privilegedRoles).length > 0
}

/** True when ANY mutable body string leaf carries the caller's own role/privilege value. */
export function hasCallerRoleBody(req: ChoreographRequest, roleCtx: PersonaRoleContext): boolean {
  return Boolean(
    roleCtx.callerRole && matchingRoleLeaves(req, new Set([roleCtx.callerRole])).length > 0,
  )
}

/** Patch every body leaf carrying a peer (or caller) role value to `nextRole` via `SlotTree` (zero key-name assumptions). */
export function withEnumRole(
  req: ChoreographRequest,
  roleCtx: PersonaRoleContext,
  nextRole: string,
): ChoreographRequest {
  const privLeaves = matchingRoleLeaves(req, roleCtx.privilegedRoles)
  const leaves =
    privLeaves.length > 0
      ? privLeaves
      : roleCtx.callerRole
        ? matchingRoleLeaves(req, new Set([roleCtx.callerRole]))
        : []
  if (leaves.length === 0) return req
  let tree = SLOT_CODEC.decode({
    method: req.method,
    path: req.path,
    ...(req.headers ? { headers: req.headers } : {}),
    ...(req.body !== undefined ? { body: req.body } : {}),
  })
  for (const l of leaves) tree = SLOT_CODEC.patchSlot(tree, l.path, nextRole)
  const enc = SLOT_CODEC.encode(tree)
  return enc.body !== undefined ? { ...req, body: enc.body } : req
}

function benignPatchRequest(
  termFact: HostExchangeFact,
  probe: ChoreographRequest,
  stripHeaders?: ReadonlySet<string>,
): ChoreographRequest {
  const benign = { displayName: BENIGN_READBACK_VALUE, display_name: BENIGN_READBACK_VALUE }
  const parsed = parseJsonSafe(probe.body),
    hasMembership = Boolean(parsed && typeof parsed === 'object' && 'membership' in parsed)
  return {
    role: 'before_readback',
    origin: termFact.origin,
    method: 'PATCH',
    path: probe.path,
    headers: sanitizeReplayHeaders(termFact.requestHeaders, 'PATCH', true, stripHeaders),
    body: JSON.stringify(hasMembership ? { membership: benign, ...benign } : benign),
  }
}

/** Privileged sibling reads the probe persona was (or may be) denied: prior denied GETs first, then route-catalog witnesses. */
function unlockCandidates(
  factLog: HostFactLog,
  termFact: HostExchangeFact,
  termDecoded: DecodedRequest,
  witnesses: readonly ExperimentArm[],
): string[] {
  const originLc = norm(termFact.origin),
    out: string[] = []
  const add = (path: string): void => {
    const base = basePathOf(path)
    if (base !== basePathOf(termFact.pathAndQuery) && !out.includes(path)) out.push(path)
  }
  for (const f of [...factLog.orderedExchanges()].reverse()) {
    if (
      norm(f.origin) !== originLc ||
      norm(f.actor) !== norm(termFact.actor) ||
      f.method.toUpperCase() !== 'GET' ||
      (f.status !== 401 && f.status !== 403)
    )
      continue
    if (decodeFact(f).operationKey !== termDecoded.operationKey) add(f.pathAndQuery)
  }
  for (const w of witnesses)
    if (norm(w.origin) === originLc && w.method.toUpperCase() === 'GET') add(w.path)
  return out.slice(0, MAX_UNLOCK_CANDIDATES)
}

/**
 * Ordered readback strategies for a mutation probe: GET state readback (exact / parent / recorded read op), then a benign
 * field-only PATCH readback by the probe persona for role-surface PATCHes, then privileged-sibling capability unlocks
 * (denied before the probe, granted after) for role mutations.
 */
export function planReadbackStrategies(params: {
  readonly factLog: HostFactLog
  readonly termFact: HostExchangeFact
  readonly termDecoded: DecodedRequest
  readonly probe: ChoreographRequest
  readonly roleCtx: PersonaRoleContext
  readonly witnessCandidates?: readonly ExperimentArm[]
  readonly stripHeaders?: ReadonlySet<string>
}): ReadbackStrategy[] {
  const { factLog, termFact, termDecoded, probe, roleCtx, stripHeaders } = params,
    out: ReadbackStrategy[] = []
  const enumRole = isEnumRoleBody(probe, roleCtx),
    selfPath = isSelfScopedEnumPath(probe.path),
    selfRead = enumRole,
    readbackStrip = selfRead ? undefined : stripHeaders
  const plan = resolveMutationReadbackPlan(factLog, termFact, termDecoded, readbackStrip),
    actor = selfRead ? 'probe' : 'readback'
  if (plan) {
    out.push({
      label: 'before_readback',
      afterLabel: 'after_readback',
      actor,
      expect: 'ok',
      req: plan.primary,
      unlock: false,
    })
    if (plan.alt)
      out.push({
        label: 'before_readback_parent',
        afterLabel: 'after_readback',
        actor,
        expect: 'ok',
        req: { ...plan.alt, role: 'before_readback' },
        unlock: false,
      })
  }
  if (probe.method.toUpperCase() === 'PATCH' && enumRole && selfPath) {
    out.push({
      label: 'before_readback_patch',
      afterLabel: 'after_readback',
      actor: 'probe',
      expect: 'ok',
      req: benignPatchRequest(termFact, probe, readbackStrip),
      unlock: false,
    })
  }
  if (enumRole) {
    const headers = sanitizeReplayHeaders(termFact.requestHeaders, 'GET', false, stripHeaders)
    for (const path of unlockCandidates(
      factLog,
      termFact,
      termDecoded,
      params.witnessCandidates ?? [],
    )) {
      out.push({
        label: 'before_unlock',
        afterLabel: 'after_unlock',
        actor: 'probe',
        expect: 'denied',
        req: { role: 'denied_control', origin: termFact.origin, method: 'GET', path, headers },
        unlock: true,
      })
    }
  }
  return out
}
