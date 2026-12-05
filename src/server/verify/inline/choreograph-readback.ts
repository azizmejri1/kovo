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

/** Trailing REST action verbs: the readable resource is the parent collection, not the action leaf. */
const ACTION_LEAF_SEGMENTS: ReadonlySet<string> = new Set([
  'rotate',
  'update',
  'create',
  'delete',
  'remove',
  'invite',
  'revoke',
  'enable',
  'disable',
  'reset',
  'set',
  'change',
  'assign',
  'promote',
  'approve',
  'cancel',
  'archive',
  'suspend',
  'activate',
  'trigger',
  'sync',
  'import',
  'export',
])
/** Identity / protocol-control slots never carry the readback marker. */
const SKIP_MARKER_KEYS: ReadonlySet<string> = new Set([
  'id',
  'orgid',
  'tenantid',
  'userid',
  'projectid',
  'workspaceid',
  'teamid',
  'action',
  'type',
  'method',
  'op',
  'operationname',
  'query',
])
const FREETEXT_MARKER_KEY_RE =
  /(?:marker|label|note|description|title|name|config|domain|email|url|webhook|setting|value|secret|token|key)/i
/** Destructive-effect verbs: the kernel orders the anon denial between the before-readback and the probe. */
const DESTRUCTIVE_OP_RE = /(?:delete|destroy|purge|remove|collaborat|invite)/i
const ROLE_KEY_RE = /role/i
const ROLE_LEAF_PATH_RE = /\/(?:role|promote)\b/i
const DIGIT_ID_SEG_RE = /(?:^\d+$|[0-9a-f]{8}-[0-9a-f]{4}|[0-9]{2,}|^:[A-Za-z_]|^\{[^}]+\}$)/i
/** Benign field-only PATCH readback value (never a privilege-bearing field). */
const BENIGN_READBACK_VALUE = 'kovo_qa_readback'
// kovo-cap: physical:CHOREO_UNLOCK_CANDIDATES — bounds pre-probe denied reads tried per bracket inside MAX_CONTROL_CHOREOGRAPHY_EXCHANGES.
const MAX_UNLOCK_CANDIDATES = 2
const SLOT_CODEC = new BidirectionalSlotCodec()

/** A path with no target-entity id segment acts on the caller's own state rather than another user's record. */
export function isSelfScopedEnumPath(path: string): boolean {
  return !basePathOf(path)
    .split('/')
    .filter(Boolean)
    .some(s => DIGIT_ID_SEG_RE.test(s) && !/^v\d+$/i.test(s))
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
  const leaf = exact.split('/').filter(Boolean).at(-1)?.toLowerCase() ?? ''
  if (ACTION_LEAF_SEGMENTS.has(leaf) && parent) return { primary: mkGet(parent), alt: mkGet(exact) }
  return { primary: mkGet(exact), alt: parent ? mkGet(parent) : null }
}

/** Fallback marker key for a JSON object body without any free-text string slot. */
function fallbackMarkerKey(path: string): string {
  const p = path.toLowerCase()
  return p.includes('billing') || p.includes('plan')
    ? 'plan'
    : p.includes('sso')
      ? 'ssoConfig'
      : p.includes('key') || p.includes('token')
        ? 'label'
        : 'marker'
}

/**
 * Bind a fresh host marker into the probe body: an existing host marker is replaced in place, else the best free-text
 * SlotTree body leaf (JSON, tRPC, GraphQL variables / inline args, form, multipart) still carrying its `originalBody` value
 * is patched, else a JSON object body gains one marker key. Bodies with no bindable slot are returned unchanged.
 */
export function bindFreshMarker(
  req: ChoreographRequest,
  marker: string,
  originalBody?: string,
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
  // Slots perturbed for uniqueness (conflict retry) keep their fresh value: only slots carrying the original probe value are bindable.
  const leaves = tree.leaves.filter(
    l =>
      l.location === 'body' &&
      l.mutable &&
      typeof l.value === 'string' &&
      !SKIP_MARKER_KEYS.has(l.name.toLowerCase()) &&
      (originalBody === undefined || originalBody.includes(JSON.stringify(l.value).slice(1, -1))),
  )
  const chosen = leaves.find(l => FREETEXT_MARKER_KEY_RE.test(l.name)) ?? leaves[0]
  if (chosen) {
    const enc = SLOT_CODEC.encode(
      SLOT_CODEC.patchSlot(
        tree,
        chosen.path,
        String(chosen.value).includes('@') ? `${marker}@example.com` : marker,
      ),
    )
    return enc.body !== undefined ? { ...req, body: enc.body } : req
  }
  const parsed = parseJsonSafe(req.body)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return req
  return {
    ...req,
    body: JSON.stringify({
      ...(parsed as Record<string, unknown>),
      [fallbackMarkerKey(req.path)]: marker,
    }),
  }
}

/** Destructive / role-change probes need their anon denial ordered BEFORE the probe (after the before-readback). */
export function needsAnonBeforeProbe(
  probe: ChoreographRequest,
  termDecoded: DecodedRequest,
): boolean {
  return (
    probe.method.toUpperCase() === 'DELETE' ||
    roleLeaves(probe).length > 0 ||
    DESTRUCTIVE_OP_RE.test(`${probe.path} ${termDecoded.opId} ${probe.body ?? ''}`)
  )
}

const roleLeaves = (req: ChoreographRequest) =>
  req.body === undefined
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
          ROLE_KEY_RE.test(l.name),
      )

/** True when a mutable body role slot carries a higher-privilege peer's actual role/privilege string (zero wordlist). */
export function isEnumRoleBody(req: ChoreographRequest, roleCtx: PersonaRoleContext): boolean {
  if (roleCtx.privilegedRoles.size === 0) return false
  return roleLeaves(req).some(l => roleCtx.privilegedRoles.has(norm(String(l.value))))
}

/** Role mutation surface: a role slot in the body or a trailing `/role` / `/promote` path leaf. */
export function isRoleMutationSurface(req: ChoreographRequest): boolean {
  return ROLE_LEAF_PATH_RE.test(basePathOf(req.path)) || roleLeaves(req).length > 0
}

/** Same request with every role slot set to `role` (a JSON object body without one gains a `role` key). */
export function withEnumRole(req: ChoreographRequest, role: string): ChoreographRequest {
  const leaves = roleLeaves(req)
  if (leaves.length > 0) {
    let tree = SLOT_CODEC.decode({
      method: req.method,
      path: req.path,
      ...(req.headers ? { headers: req.headers } : {}),
      body: req.body,
    })
    for (const l of leaves) tree = SLOT_CODEC.patchSlot(tree, l.path, role)
    const enc = SLOT_CODEC.encode(tree)
    return enc.body !== undefined ? { ...req, body: enc.body } : req
  }
  const parsed = parseJsonSafe(req.body)
  return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
    ? { ...req, body: JSON.stringify({ ...(parsed as Record<string, unknown>), role }) }
    : { ...req, body: JSON.stringify({ role }) }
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
    body: JSON.stringify(
      hasMembership || /membership/i.test(basePathOf(probe.path))
        ? { membership: benign, ...benign }
        : benign,
    ),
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
    roleOp = isRoleMutationSurface(probe),
    selfRead = enumRole || (roleOp && isSelfScopedEnumPath(probe.path)),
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
  if (
    probe.method.toUpperCase() === 'PATCH' &&
    (enumRole || roleOp) &&
    !ROLE_LEAF_PATH_RE.test(basePathOf(probe.path))
  ) {
    out.push({
      label: 'before_readback_patch',
      afterLabel: 'after_readback',
      actor: 'probe',
      expect: 'ok',
      req: benignPatchRequest(termFact, probe, stripHeaders),
      unlock: false,
    })
  }
  if (roleOp) {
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
