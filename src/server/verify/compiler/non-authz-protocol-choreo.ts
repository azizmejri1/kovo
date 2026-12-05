/**
 * Host-side differential-probe choreographies for protocol-state non-AuthZ kernel oracles:
 *   - `mass_assignment` (`evaluateAuthorityTwinMassAssign`): synthesizes the 5-arm authority twin
 *     (before readback -> control write with restricted leaf stripped + unique email rotation ->
 *     clean-twin readback -> variant write with restricted leaf + unique email rotation -> after
 *     readback) whenever the investigator cites 1 variant exchange or identical-body exchanges.
 *   - `csrf` (`evaluateCsrfBypass`): injects a host-minted high-entropy token (`kovo_csrf_<20hex>`)
 *     into the free-text leaf of a JSON or form-encoded write, then replays the full 5-arm bracket
 *     (valid same-origin control, anonymous unauth control, before readback, cross-origin
 *     token-stripped probe, after readback).
 *   - `prototype_pollution` (`evaluateAuthorityTwinMassAssign`, PP class): benign twin without the
 *     prototype segment vs. a variant writing a host-minted `kovo_pp_<20hex>` canary under it.
 * `csrf` / `prototype_pollution` return a structured `ChoreoOutcome` (never a silent static fallback).
 *
 * Pure structural logic (zero app-specific vocabulary/regexes, depth bounded by
 * `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`); every verdict still comes from the untouched confirmation kernel.
 */
import { randomBytes } from 'node:crypto'
import { HostFactLog, type HostExchangeFact } from '../../host-fact-log.ts'
import type { NonAuthzCustodyRequest } from '../inline/non-authz-dispatch.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import { parseJsonSafe } from '../inline/verify-prove-handlers-shared.ts'
import { ANON_PRINCIPAL } from './trace-witness-plan.ts'
import {
  browserSimpleContentType,
  buildCrossOriginProbeHeaders,
  buildReplayHeaders,
  cloneJson,
  decodeRequestBody,
  deleteJsonPath,
  EMAIL_SHAPE_RE,
  encodeBody,
  hasAntiForgeryArtifact,
  isAntiForgeryName,
  isProtoSeg,
  JSON_CONTENT_TYPE,
  makeSender,
  MUTATING_METHODS,
  parseJsonObj,
  pathOnly,
  preflightGrantsCredentialedJson,
  readJsonPath,
  resolveReadbackSpec,
  rotateUniqueEmails,
  samePath,
  scalarLeaves,
  setJsonPath,
  stripAntiForgeryDeep,
  stripAntiForgeryQuery,
  substituteQueryValues,
  toProtocolArm,
  type ScalarLeaf,
} from './non-authz-choreo-primitives.ts'
import {
  extractProtocolInputScope,
  framedReadback,
  protocolArmOf,
  unframePath,
} from './protocol-input-scope.ts'

export interface NonAuthzChoreoResult {
  readonly request: NonAuthzCustodyRequest
  readonly facts: readonly Readonly<HostExchangeFact>[]
}
/** Choreography verdict: the 5-arm custody request, or a structured reason it could not be built (never a fallback). */
export type ChoreoOutcome =
  | ({ readonly ok: true } & NonAuthzChoreoResult)
  | { readonly ok: false; readonly reason: string; readonly hint: string }
const unavailable = (reason: string, hint: string): ChoreoOutcome => ({ ok: false, reason, hint })
const TRANSPORT_HINT = 'A choreography arm got no response: retry once the target origin responds.'

const CROSS_ORIGIN_VALUE = 'https://cross-origin.example.invalid'
const SINGLE_TOKEN_RE = /^(?:[a-z0-9]+(?:[_.:-][a-z0-9]+)*|[A-Z0-9]+(?:[_.:-][A-Z0-9]+)*)$/
const CSRF_CANARY_MIN_CHARS = 12
const CSRF_CANARY_MIN_UNIQUE = 8
const CANARY_HEX_BYTES = 10
const UNIQUE_SUFFIX_HEX_BYTES = 4

/** Low-privilege authenticated host persona a cited write may be re-issued under (lowest privilege first). */
export interface WriterPersona {
  readonly id: string
  readonly originAllowlist: readonly string[]
}

/** Authenticated session actor (never the canonical anonymous principal). */
export const isAuthenticatedActor = (actor: string | null | undefined): actor is string =>
  typeof actor === 'string' && actor.trim() !== '' && actor.trim() !== ANON_PRINCIPAL

const sameWriteOp = (a: Readonly<HostExchangeFact>, b: Readonly<HostExchangeFact>): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  pathOnly(a.pathAndQuery) === pathOnly(b.pathAndQuery)

interface WriteSession {
  readonly fact: Readonly<HostExchangeFact>
  readonly actor: string
}

const AUTH_ACTOR_REASON = 'requires_authenticated_actor'
const AUTH_ACTOR_HINT =
  'The authority-twin kernel needs both writes by ONE authenticated session: cite the write as a logged-in ' +
  'low-privilege persona (or configure one) instead of an anonymous request.'

/**
 * Session custody for authority-twin writes: the latest authenticated cited write on the same operation as the
 * last candidate (a low-privilege writer first), else that last write re-issued under the lowest-privilege host
 * persona in scope for its origin. `null` when no authenticated session exists (never an anonymous writer).
 */
function resolveWriteSession(
  candidates: readonly Readonly<HostExchangeFact>[],
  writers: readonly WriterPersona[],
): WriteSession | null {
  const last = candidates.at(-1)
  if (!last) return null
  const lowPriv = new Set(writers.map(w => w.id))
  const authed = candidates.filter(f => sameWriteOp(f, last) && isAuthenticatedActor(f.actor))
  const cited = authed.findLast(f => lowPriv.has(f.actor!)) ?? authed.at(-1)
  if (cited) return { fact: cited, actor: cited.actor! }
  const persona = writers.find(
    w =>
      isAuthenticatedActor(w.id) &&
      (w.originAllowlist.length === 0 || w.originAllowlist.includes(last.origin)),
  )
  return persona ? { fact: last, actor: persona.id } : null
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Request-body root of any supported envelope (`extractProtocolInputScope`: object, GraphQL, tRPC, JSON array). */
const inputRoot = (raw: string | null | undefined) => extractProtocolInputScope(raw)?.root ?? null
/** `deleteJsonPath` that descends through an array root's element (Server Action args / batch frames). */
function deleteAt(root: Record<string, unknown>, path: readonly string[]): void {
  const el = Array.isArray(root) && path.length > 1 ? (root as unknown[])[Number(path[0])] : null
  if (isPlainObject(el)) deleteJsonPath(el, path.slice(1))
  else deleteJsonPath(root, path)
}
const inScope =
  (scope: readonly string[] | null) =>
  ([p]: ScalarLeaf): boolean =>
    !scope || (p.length > scope.length && scope.every((seg, i) => p[i] === seg))

/** HTTP-2xx GraphQL envelope carrying a non-empty `errors` array (the write was refused). */
function hasGraphqlErrors(fact: Readonly<HostExchangeFact>): boolean {
  const json = parseJsonSafe(fact.rawResponseBody ?? '')
  return isPlainObject(json) && Array.isArray(json.errors) && json.errors.length > 0
}

/** True when cited facts lack a complete 5-arm differential mass-assignment trace (1 write or identical writes). */
export function needsMassAssignChoreography(facts: readonly Readonly<HostExchangeFact>[]): boolean {
  if (facts.length < 5) return true
  const [before, benign, clean, variant, after] = facts
  if (!before || !benign || !clean || !variant || !after) return true
  if ([before, clean, after].some(f => f.method.toUpperCase() !== 'GET')) return true
  if ([benign, variant].some(f => !MUTATING_METHODS.has(f.method.toUpperCase()))) return true
  // Both writes must share one authenticated session; otherwise re-choreograph under one writer.
  if (!isAuthenticatedActor(variant.actor) || benign.actor !== variant.actor) return true
  const benignObj = inputRoot(benign.rawRequestBody)
  const variantObj = inputRoot(variant.rawRequestBody)
  if (!benignObj || !variantObj) return true
  const bLeaves = scalarLeaves(benignObj)
  return !scalarLeaves(variantObj).some(([vp]) => !bLeaves.some(([bp]) => samePath(bp, vp)))
}

function findDiffLeaves(
  baseLeaves: readonly ScalarLeaf[],
  variantLeaves: readonly ScalarLeaf[],
): ScalarLeaf[] {
  const extra = variantLeaves.filter(
    ([vp]) => !vp.some(isProtoSeg) && !baseLeaves.some(([bp]) => samePath(bp, vp)),
  )
  return extra.length > 0
    ? extra
    : variantLeaves.filter(
        ([vp, vv]) =>
          !vp.some(isProtoSeg) && baseLeaves.some(([bp, bv]) => samePath(bp, vp) && bv !== vv),
      )
}

function findExplicitMassDiff(
  variantFact: Readonly<HostExchangeFact>,
  variantLeaves: readonly ScalarLeaf[],
  mutating: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
): ScalarLeaf[] {
  const targetPath = pathOnly(variantFact.pathAndQuery)
  const sameOp = (f: Readonly<HostExchangeFact>) =>
    f.origin === variantFact.origin &&
    f.method.toUpperCase() === variantFact.method.toUpperCase() &&
    pathOnly(f.pathAndQuery) === targetPath
  const prior = mutating.slice(0, -1).reverse().find(sameOp)
  const priorObj = prior ? inputRoot(prior.rawRequestBody) : null
  if (priorObj) {
    const diff = findDiffLeaves(scalarLeaves(priorObj), variantLeaves)
    if (diff.length > 0) return diff
  }
  const subset = sourceLog.orderedExchanges().findLast(f => {
    if (f.exchangeId === variantFact.exchangeId || !sameOp(f)) return false
    if ((f.status ?? 0) < 200 || (f.status ?? 0) >= 300) return false
    const obj = inputRoot(f.rawRequestBody)
    if (!obj) return false
    const leaves = scalarLeaves(obj)
    return (
      leaves.length > 0 &&
      leaves.length < variantLeaves.length &&
      leaves.every(([lp]) => variantLeaves.some(([vp]) => samePath(vp, lp)))
    )
  })
  return subset ? findDiffLeaves(scalarLeaves(inputRoot(subset.rawRequestBody)), variantLeaves) : []
}

function pickRestrictedLeaves(
  variantLeaves: readonly ScalarLeaf[],
  explicitDiff: readonly ScalarLeaf[],
  beforeJson: unknown,
): ScalarLeaf[] {
  const nonProto = variantLeaves.filter(([p]) => !p.some(isProtoSeg))
  const notPreexisting = ([p, v]: ScalarLeaf): boolean => {
    const cur = readJsonPath(beforeJson, p)
    return !(cur.found && cur.value === v)
  }
  const validDiff = explicitDiff.filter(notPreexisting)
  if (validDiff.length > 0) return validDiff
  const pool = nonProto.filter(notPreexisting)
  const candidates = pool.length > 0 ? pool : nonProto
  if (candidates.length === 0) return []
  const score = ([, v]: ScalarLeaf): number => {
    if (typeof v === 'boolean' || typeof v === 'number') return 3
    if (EMAIL_SHAPE_RE.test(v)) return -2
    return SINGLE_TOKEN_RE.test(v) ? 1 : 0
  }
  let best = candidates[0]!
  let bestScore = score(best)
  for (let i = 1; i < candidates.length; i++) {
    const cur = candidates[i]!
    const s = score(cur)
    if (s >= bestScore) {
      best = cur
      bestScore = s
    }
  }
  return [best]
}

const prefixOverlap = (a: readonly string[], b: readonly string[]): boolean =>
  a.slice(0, b.length).every((seg, i) => seg === b[i]) ||
  b.slice(0, a.length).every((seg, i) => seg === a[i])
/** Benign leaf is path-disjoint from every restricted path (no equal/ancestor/descendant, no re-rooted twin). */
const disjointBenign =
  (restricted: readonly (readonly string[])[], attackerValue: unknown) =>
  ([p, v]: ScalarLeaf): boolean =>
    v !== attackerValue && restricted.every(r => !prefixOverlap(p, r) && p.at(-1) !== r.at(-1))
const MISSING_BENIGN = unavailable(
  'mass_assignment: mass_assign_missing_benign_field',
  'Cite a write containing at least one ordinary writable field alongside the restricted field.',
)

function synthesizeControlBody(
  variantBody: Record<string, unknown>,
  restrictedLeaves: readonly ScalarLeaf[],
  beforeJson: unknown,
  ctrlSuffix: string,
  scope: readonly string[] | null,
): { readonly body: Record<string, unknown>; readonly emailMap: Map<string, string> } {
  const restrictedPaths = restrictedLeaves.map(([p]) => p)
  const restrictedValues = new Set(restrictedLeaves.map(([, v]) => v))
  const body = cloneJson(variantBody) as Record<string, unknown>
  for (const p of restrictedPaths) deleteAt(body, p)
  const emailMap = rotateUniqueEmails(body, ctrlSuffix)
  for (const [p, v] of scalarLeaves(body).filter(inScope(scope))) {
    if (!restrictedValues.has(v)) continue
    if (typeof v === 'string') setJsonPath(body, p, `${v}_ctrl_${ctrlSuffix}`)
    else deleteAt(body, p)
  }
  if (scalarLeaves(body).filter(inScope(scope)).length === 0) {
    const beforeLeaves = scalarLeaves(beforeJson).filter(
      ([p, v]) =>
        typeof v === 'string' &&
        v.trim().length > 0 &&
        !p.some(isProtoSeg) &&
        !restrictedPaths.some(rp => rp.at(-1) === p.at(-1)) &&
        !restrictedValues.has(v),
    )
    const chosen = beforeLeaves.find(([, v]) => !EMAIL_SHAPE_RE.test(String(v))) ?? beforeLeaves[0]
    if (chosen) {
      const [rp, bv] = chosen
      const bp = scope ? [...scope, rp.at(-1)!] : rp
      const m = EMAIL_SHAPE_RE.exec(String(bv))
      const next = m ? `${m[1]}+kovo_${ctrlSuffix}@${m[2]}` : `${String(bv)}_${ctrlSuffix}`
      setJsonPath(body, bp, next)
      if (m) emailMap.set(String(bv), next)
    }
  }
  return { body, emailMap }
}

/**
 * Host differential control-twin choreography for `mass_assignment` (`evaluateAuthorityTwinMassAssign`).
 * Replays before-readback, stripped control write (rotating unique emails), clean-twin readback,
 * restricted variant write (rotating unique emails), and after-readback through `transport`, with both writes
 * under ONE authenticated session. Twin edits stay inside the envelope's input DTO (`extractProtocolInputScope`:
 * GraphQL `variables`, tRPC `{ json }`, Server Action `[{ ...dto }]`) in the original frame; kernel paths/arms are
 * DTO-relative, readbacks protocol-decoded (Flight). `null` = no buildable twin; `ok: false` = preflight rejection.
 */
export async function choreographMassAssignment(
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
  transport: LiveChoreographTransport,
  writers: readonly WriterPersona[] = [],
): Promise<ChoreoOutcome | null> {
  const mutating = citedFacts.filter(
    f => MUTATING_METHODS.has(f.method.toUpperCase()) && inputRoot(f.rawRequestBody) !== null,
  )
  if (mutating.length === 0) return null
  const session = resolveWriteSession(mutating, writers)
  if (!session)
    return unavailable(`mass_assignment: mass_assign_${AUTH_ACTOR_REASON}`, AUTH_ACTOR_HINT)
  const { fact: variantFact, actor: writer } = session
  const input = extractProtocolInputScope(variantFact.rawRequestBody)!
  const { root: variantBody, scope, frame } = input
  const readJson = (f: Readonly<HostExchangeFact>) => framedReadback(f, input)
  const arm = (f: Readonly<HostExchangeFact>) => protocolArmOf(f, input.kind === 'trpc')
  const variantLeaves = scalarLeaves(variantBody).filter(inScope(scope))
  if (variantLeaves.length === 0) return null

  const priorAndVariant = mutating.slice(0, mutating.indexOf(variantFact) + 1)
  const explicitDiff = findExplicitMassDiff(
    variantFact,
    variantLeaves,
    priorAndVariant,
    sourceLog,
  ).filter(inScope(scope))
  const readback = resolveReadbackSpec(variantFact, citedFacts, sourceLog)
  const reader = isAuthenticatedActor(readback.actor) ? readback.actor : writer
  const rbHeaders = buildReplayHeaders(readback.requestHeaders, {})
  const writeHeaders = buildReplayHeaders(variantFact.requestHeaders, { bodyCodec: 'json' })

  let send = makeSender(transport, new HostFactLog(), variantFact.origin)
  const runGet = (p: string) => send('GET', p, rbHeaders, reader)
  const runWrite = (body: Record<string, unknown>) =>
    send(variantFact.method, variantFact.pathAndQuery, writeHeaders, writer, JSON.stringify(body))

  let beforeFact = await runGet(readback.pathAndQuery)
  if (!beforeFact) return null
  const beforeJson = readJson(beforeFact)
  const restrictedLeaves = pickRestrictedLeaves(variantLeaves, explicitDiff, beforeJson)
  if (restrictedLeaves.length === 0) return null
  const [writePath, attackerValue] = restrictedLeaves[0]!

  const ctrlSuffix = randomBytes(UNIQUE_SUFFIX_HEX_BYTES).toString('hex')
  const varSuffix = randomBytes(UNIQUE_SUFFIX_HEX_BYTES).toString('hex')
  const ctrl = synthesizeControlBody(variantBody, restrictedLeaves, beforeJson, ctrlSuffix, scope)
  const variantBodyFresh = cloneJson(variantBody) as Record<string, unknown>
  const varEmailMap = rotateUniqueEmails(
    variantBodyFresh,
    varSuffix,
    restrictedLeaves.map(([p]) => p),
  )

  const benignOk = disjointBenign([writePath], attackerValue)
  if (!scalarLeaves(ctrl.body).filter(inScope(scope)).some(benignOk)) return MISSING_BENIGN
  let benignFact = await runWrite(ctrl.body)
  if (!benignFact) return null
  // 409 Conflict retry for non-email unique keys: append fresh suffix to first string leaf.
  if (benignFact.status === 409 && ctrl.emailMap.size === 0) {
    const firstStr = scalarLeaves(ctrl.body)
      .filter(inScope(scope))
      .find(([, v]) => typeof v === 'string')
    if (firstStr) {
      const [sp, sv] = firstStr
      setJsonPath(ctrl.body, sp, `${String(sv)}_kovo_${ctrlSuffix}`)
      if (readJsonPath(variantBodyFresh, sp).found)
        setJsonPath(variantBodyFresh, sp, `${String(sv)}_kovo_${varSuffix}`)
      send = makeSender(transport, new HostFactLog(), variantFact.origin)
      beforeFact = await runGet(readback.pathAndQuery)
      benignFact = beforeFact ? await runWrite(ctrl.body) : null
      if (!beforeFact || !benignFact) return null
    }
  }

  if (input.kind === 'graphql' && hasGraphqlErrors(benignFact))
    return unavailable(
      `mass_assignment: the benign control write (restricted input field stripped) returned GraphQL errors (HTTP ${benignFact.status ?? 0})`,
      'Cite a GraphQL mutation whose input object stays valid without the restricted field (pass optional fields in variables).',
    )
  const cleanFact = await runGet(substituteQueryValues(readback.pathAndQuery, ctrl.emailMap))
  const probeFact = cleanFact ? await runWrite(variantBodyFresh) : null
  const afterFact = probeFact
    ? await runGet(substituteQueryValues(readback.pathAndQuery, varEmailMap))
    : null
  if (!cleanFact || !probeFact || !afterFact) return null

  const cleanJson = readJson(cleanFact)
  const afterJson = readJson(afterFact)
  const leafName = writePath.at(-1)
  const exactAfter = readJsonPath(afterJson, writePath)
  const restrictedReadPath =
    exactAfter.found && exactAfter.value === attackerValue && !writePath.some(isProtoSeg)
      ? writePath
      : (scalarLeaves(afterJson).find(
          ([p, v]) => v === attackerValue && p.at(-1) === leafName && !p.some(isProtoSeg),
        )?.[0] ??
        scalarLeaves(cleanJson).find(([p]) => p.at(-1) === leafName && !p.some(isProtoSeg))?.[0] ??
        writePath.filter(seg => !isProtoSeg(seg)))

  const benignLeaves = scalarLeaves(ctrl.body)
    .filter(inScope(scope))
    .filter(disjointBenign([writePath, restrictedReadPath], attackerValue))
  const echoed = ([p, v]: ScalarLeaf) => {
    const r = readJsonPath(cleanJson, p)
    return r.found && r.value === v
  }
  const benignLeaf = benignLeaves.find(echoed) ?? benignLeaves[0]
  if (!benignLeaf) return MISSING_BENIGN
  const [benignPath, benignValue] = benignLeaf

  return {
    ok: true,
    request: {
      family: 'protocol_state',
      input: {
        oracle: 'authority_twin_mass_assign',
        input: {
          vulnClass: 'mass_assignment',
          restrictedWritePath: unframePath(writePath, frame),
          restrictedReadPath: unframePath(restrictedReadPath, frame),
          attackerValue,
          benignFieldPath: unframePath(benignPath, frame),
          benignValue,
          beforeReadback: arm(beforeFact),
          benignControlWrite: arm(benignFact),
          cleanTwinReadback: arm(cleanFact),
          probeWrite: arm(probeFact),
          afterReadback: arm(afterFact),
        },
      },
    },
    facts: [beforeFact, benignFact, cleanFact, probeFact, afterFact],
  }
}

function resolveCredentialCarrier(fact: Readonly<HostExchangeFact>): 'cookie' | 'header' | null {
  if (!fact.credentialPlacement?.mixed && fact.ambientAuth === 'cookie') return 'cookie'
  if (fact.ambientAuth === 'header' || fact.ambientAuth === 'bearer') return 'header'
  const keys = new Set(Object.keys(fact.requestHeaders).map(k => k.toLowerCase()))
  if (keys.has('authorization') || keys.has('x-api-key') || keys.has('x-auth-token'))
    return 'header'
  return keys.has('cookie') ? 'cookie' : null
}

function hasSufficientCanaryEntropy(value: string): boolean {
  const trimmed = value.trim()
  return trimmed.length >= CSRF_CANARY_MIN_CHARS && new Set(trimmed).size >= CSRF_CANARY_MIN_UNIQUE
}

const mintCanary = (prefix: string): string =>
  `${prefix}_${randomBytes(CANARY_HEX_BYTES).toString('hex')}`

/** Free-text string leaf for a host-minted value: prefer a key the readback echoes, then a non-email value. */
function pickFreeTextLeaf(leaves: readonly ScalarLeaf[], readbackJson: unknown): ScalarLeaf | null {
  const keys = new Set(scalarLeaves(readbackJson).map(([p]) => p.at(-1)!))
  const str = leaves.filter(([, v]) => typeof v === 'string')
  const echoed = str.filter(([p]) => keys.has(p.at(-1)!))
  const notEmail = ([, v]: ScalarLeaf) => !EMAIL_SHAPE_RE.test(String(v))
  return echoed.find(notEmail) ?? echoed[0] ?? str.find(notEmail) ?? str[0] ?? null
}

type ProbeSender = ReturnType<typeof makeSender>
type BrowserProbeOutcome =
  | { readonly kind: 'sent'; readonly fact: Readonly<HostExchangeFact> }
  | { readonly kind: 'transport_failed' }
  | { readonly kind: 'preflight_protected'; readonly status: number }

/** Statuses by which a server refuses a body for its content-type rather than its authorization. */
const CONTENT_TYPE_REFUSAL_STATUSES: ReadonlySet<number> = new Set([400, 415])

/**
 * Sends the cross-origin CSRF probe in the shape a hostile page's browser can actually emit. First a preflight-free
 * request (form or `text/plain` body); if that is refused and the body is JSON, an uncredentialed `OPTIONS`
 * preflight must grant credentialed `application/json` from the attacker origin before a JSON probe is sent.
 * A content-type refusal plus a denied preflight fails closed as `preflight_protected` (0 FP on JSON-only apps).
 */
async function sendBrowserReachableProbe(p: {
  readonly send: ProbeSender
  readonly method: string
  readonly path: string
  readonly body: string
  readonly codec: 'json' | 'form'
  readonly crossOrigin: string
  readonly headersFor: (contentType: string) => Record<string, string>
  readonly actor: string | null
  readonly ambientAuth: HostExchangeFact['ambientAuth']
}): Promise<BrowserProbeOutcome> {
  const fire = (contentType: string) =>
    p.send(p.method, p.path, p.headersFor(contentType), p.actor, p.body, p.ambientAuth)
  const simple = await fire(browserSimpleContentType(p.codec))
  if (!simple) return { kind: 'transport_failed' }
  const status = simple.status ?? 0
  if ((status >= 200 && status < 300) || p.codec === 'form') return { kind: 'sent', fact: simple }
  const preflight = await p.send(
    'OPTIONS',
    p.path,
    {
      origin: p.crossOrigin,
      'access-control-request-method': p.method.toUpperCase(),
      'access-control-request-headers': 'content-type',
    },
    null,
  )
  if (!preflight) return { kind: 'transport_failed' }
  if (preflightGrantsCredentialedJson(preflight, p.crossOrigin, p.method)) {
    const json = await fire(JSON_CONTENT_TYPE)
    return json ? { kind: 'sent', fact: json } : { kind: 'transport_failed' }
  }
  return CONTENT_TYPE_REFUSAL_STATUSES.has(status)
    ? { kind: 'preflight_protected', status }
    : { kind: 'sent', fact: simple }
}

/**
 * Host-minted high-entropy token injection + 5-arm differential replay for `csrf` (`evaluateCsrfBypass`) over JSON
 * or form-encoded bodies. Injects `kovo_csrf_<20hex>` into the free-text leaf whenever the recorded value lacks
 * entropy (or would collide with the control/before state), then runs valid same-origin control, anonymous unauth
 * control, before readback, cross-origin token-stripped probe, and after readback. Never emits an empty canary.
 */
export async function choreographCsrf(
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
  transport: LiveChoreographTransport,
): Promise<ChoreoOutcome> {
  const mutating = citedFacts.filter(
    f => MUTATING_METHODS.has(f.method.toUpperCase()) && decodeRequestBody(f) !== null,
  )
  const probeFact = mutating.at(-1)
  if (!probeFact)
    return unavailable(
      'csrf: no cited state-changing exchange carries a JSON or form-encoded body',
      "Cite the victim's state-changing request (JSON or application/x-www-form-urlencoded body) recorded by http_send.",
    )
  const { codec, obj: probeBodyRaw } = decodeRequestBody(probeFact)!
  scalarLeaves(probeBodyRaw) // Fail closed on depth ceiling before any network I/O.

  const targetPath = pathOnly(probeFact.pathAndQuery)
  const sameTarget = (f: Readonly<HostExchangeFact>): boolean =>
    f.origin === probeFact.origin &&
    f.method.toUpperCase() === probeFact.method.toUpperCase() &&
    pathOnly(f.pathAndQuery) === targetPath &&
    decodeRequestBody(f) !== null

  const validBase =
    mutating.find(f => sameTarget(f) && hasAntiForgeryArtifact(f)) ??
    sourceLog
      .orderedExchanges()
      .filter(f => sameTarget(f) && hasAntiForgeryArtifact(f))
      .at(-1) ??
    probeFact

  const victimActor = probeFact.actor ?? validBase.actor ?? null
  const ambientAuth =
    probeFact.ambientAuth !== 'unknown' ? probeFact.ambientAuth : validBase.ambientAuth
  const carrier = resolveCredentialCarrier(probeFact) ?? resolveCredentialCarrier(validBase)
  const recordedOrigin = probeFact.requestHeaders.origin ?? probeFact.requestHeaders.Origin ?? null
  const crossOrigin =
    recordedOrigin &&
    /^https?:\/\//i.test(recordedOrigin) &&
    recordedOrigin.toLowerCase() !== probeFact.origin.toLowerCase()
      ? recordedOrigin
      : CROSS_ORIGIN_VALUE

  // Kernel contract: the same-origin control is the app's own accepted write path (`csrfToken: 'valid'`). When the
  // app shows no token mechanism at all, that path is tokenless, so soundness rests on the probe below being a
  // request a hostile page's browser can genuinely send: token stripped from headers, query, and nested body;
  // CORS-safelisted headers only; a preflight-free content-type unless a credentialed preflight grants JSON.
  const tokenObserved = hasAntiForgeryArtifact(validBase)
  const valid = decodeRequestBody(validBase) ?? { codec, obj: cloneJson(probeBodyRaw) }
  const validBody = valid.obj as Record<string, unknown>
  const probeBody = stripAntiForgeryDeep(probeBodyRaw).value as Record<string, unknown>
  const probePath = stripAntiForgeryQuery(probeFact.pathAndQuery).pathAndQuery
  const readback = resolveReadbackSpec(probeFact, citedFacts, sourceLog)
  const rbHeaders = buildReplayHeaders(readback.requestHeaders, {})
  const declaredType = codec === 'form' ? browserSimpleContentType('form') : JSON_CONTENT_TYPE
  const crossHeaders = (contentType: string) =>
    buildCrossOriginProbeHeaders(probeFact.requestHeaders, { origin: crossOrigin, contentType })
  const validHeaders = buildReplayHeaders(validBase.requestHeaders, {
    bodyCodec: valid.codec,
    overrideOrigin: probeFact.origin,
    sameOriginReferer: probeFact.origin,
  })

  const send = makeSender(transport, new HostFactLog(), probeFact.origin)
  const sendMut = (
    path: string,
    headers: Readonly<Record<string, string>>,
    actor: string | null,
    body: string,
    auth: HostExchangeFact['ambientAuth'],
  ) => send(probeFact.method, path, headers, actor, body, auth)
  const sendRead = () =>
    send('GET', readback.pathAndQuery, rbHeaders, victimActor, undefined, ambientAuth)

  const validFact = await sendMut(
    validBase.pathAndQuery,
    validHeaders,
    victimActor,
    encodeBody(valid.codec, validBody),
    ambientAuth,
  )
  const unauthFact = validFact
    ? await sendMut(
        probePath,
        crossHeaders(declaredType),
        null,
        encodeBody(codec, probeBody),
        'unknown',
      )
    : null
  const beforeFact = unauthFact ? await sendRead() : null
  if (!validFact || !unauthFact || !beforeFact)
    return unavailable('csrf: ' + TRANSPORT_HINT, TRANSPORT_HINT)

  const stringLeaves = scalarLeaves(probeBody).filter(
    ([p, v]) => typeof v === 'string' && !isAntiForgeryName(p.at(-1)!),
  )
  const chosen = pickFreeTextLeaf(stringLeaves, parseJsonSafe(beforeFact.rawResponseBody ?? ''))
  if (!chosen)
    return unavailable(
      'csrf: the cited write has no free-text string field to carry a host-minted canary',
      'Cite a write with a free-text field (name, label, description) so the host can mint a canary into it.',
    )
  const [targetLeafPath, origVal] = chosen
  const origStr = String(origVal)
  const needsFreshToken =
    !hasSufficientCanaryEntropy(origStr) ||
    (beforeFact.rawResponseBody ?? '').includes(origStr) ||
    JSON.stringify(validBody).includes(origStr)
  const canary = needsFreshToken ? mintCanary('kovo_csrf') : origStr.trim()
  if (needsFreshToken) setJsonPath(probeBody, targetLeafPath, canary)

  const probe = await sendBrowserReachableProbe({
    send,
    method: probeFact.method,
    path: probePath,
    body: encodeBody(codec, probeBody),
    codec,
    crossOrigin,
    headersFor: crossHeaders,
    actor: victimActor,
    ambientAuth,
  })
  if (probe.kind === 'preflight_protected')
    return unavailable(
      `csrf: csrf_preflight_protected — the endpoint rejected a preflight-free content-type (HTTP ${probe.status})` +
        ` and denied a credentialed cross-origin JSON preflight${tokenObserved ? '' : ' (no anti-forgery token observed)'}`,
      'A hostile page cannot send this write cross-origin; cite a write reachable by a browser form or simple request.',
    )
  const crossFact = probe.kind === 'sent' ? probe.fact : null
  const afterFact = crossFact ? await sendRead() : null
  if (!crossFact || !afterFact) return unavailable('csrf: ' + TRANSPORT_HINT, TRANSPORT_HINT)

  return {
    ok: true,
    request: {
      family: 'protocol_state',
      input: {
        oracle: 'csrf_bypass',
        input: {
          canary,
          validCsrfControl: {
            ...toProtocolArm(validFact),
            csrfToken: 'valid',
            requestOrigin: probeFact.origin,
            credentialCarrier: carrier,
          },
          unauthControl: {
            ...toProtocolArm(unauthFact),
            principalId: null,
            credentialFingerprint: null,
            csrfToken: 'missing',
            requestOrigin: crossOrigin,
            credentialCarrier: null,
          },
          beforeReadback: toProtocolArm(beforeFact),
          crossOriginProbe: {
            ...toProtocolArm(crossFact),
            csrfToken: 'missing',
            requestOrigin: crossOrigin,
            credentialCarrier: carrier,
          },
          afterReadback: toProtocolArm(afterFact),
        },
      },
    },
    facts: [validFact, unauthFact, beforeFact, crossFact, afterFact],
  }
}

/**
 * Host differential twin for `prototype_pollution` (`evaluateAuthorityTwinMassAssign`, PP class): before readback,
 * benign write (prototype subtree stripped, free-text leaf freshened), clean-twin readback, variant write carrying a
 * host-minted `kovo_pp_<20hex>` canary under the recorded prototype segment, after readback. A server that ignores
 * the prototype segment never surfaces the canary, so the kernel rejects the clean twin.
 */
export async function choreographPrototypePollution(
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
  transport: LiveChoreographTransport,
  writers: readonly WriterPersona[] = [],
): Promise<ChoreoOutcome> {
  const protoLeaf = (f: Readonly<HostExchangeFact>) =>
    MUTATING_METHODS.has(f.method.toUpperCase())
      ? scalarLeaves(parseJsonObj(f.rawRequestBody)).find(([p]) => p.some(isProtoSeg))
      : undefined
  const protoWrites = citedFacts.filter(f => protoLeaf(f) !== undefined)
  if (protoWrites.length === 0)
    return unavailable(
      'prototype_pollution: no cited JSON write sets a key under __proto__ / constructor.prototype',
      'Cite the JSON write whose body nests a key under __proto__ (or constructor.prototype); the host mints the canary.',
    )
  const session = resolveWriteSession(protoWrites, writers)
  if (!session) return unavailable(`prototype_pollution: pp_${AUTH_ACTOR_REASON}`, AUTH_ACTOR_HINT)
  const { fact: variantFact, actor: writer } = session
  const [protoPath] = protoLeaf(variantFact)!
  const writePath = protoPath
  const ownReadPath = writePath.filter(seg => !isProtoSeg(seg))
  const benignBody = cloneJson(parseJsonObj(variantFact.rawRequestBody)) as Record<string, unknown>
  for (const [p] of scalarLeaves(benignBody).filter(([lp]) => lp.some(isProtoSeg)))
    deleteJsonPath(benignBody, p.slice(0, p.findIndex(isProtoSeg) + 1))

  const readback = resolveReadbackSpec(variantFact, citedFacts, sourceLog)
  const send = makeSender(transport, new HostFactLog(), variantFact.origin)
  const rbHeaders = buildReplayHeaders(readback.requestHeaders, {})
  const writeHeaders = buildReplayHeaders(variantFact.requestHeaders, { bodyCodec: 'json' })
  const reader = isAuthenticatedActor(readback.actor) ? readback.actor : writer
  const runGet = () => send('GET', readback.pathAndQuery, rbHeaders, reader)
  const runWrite = (body: Record<string, unknown>) =>
    send(variantFact.method, variantFact.pathAndQuery, writeHeaders, writer, JSON.stringify(body))

  const beforeFact = await runGet()
  if (!beforeFact) return unavailable('prototype_pollution: ' + TRANSPORT_HINT, TRANSPORT_HINT)
  const benignLeaf = pickFreeTextLeaf(
    scalarLeaves(benignBody).filter(([p]) => !samePath(p, ownReadPath)),
    parseJsonSafe(beforeFact.rawResponseBody ?? ''),
  )
  if (!benignLeaf)
    return unavailable(
      'prototype_pollution: the cited write has no free-text field outside the prototype segment for the benign twin',
      'Cite a write that also sets a free-text field (name, label, description) next to the prototype segment.',
    )
  const [benignPath, origBenign] = benignLeaf
  const benignValue = `${String(origBenign)}_${randomBytes(UNIQUE_SUFFIX_HEX_BYTES).toString('hex')}`
  const canary = mintCanary('kovo_pp')
  const variantBody = cloneJson(benignBody) as Record<string, unknown>
  setJsonPath(benignBody, benignPath, benignValue)
  setJsonPath(
    variantBody,
    benignPath,
    `${String(origBenign)}_${randomBytes(UNIQUE_SUFFIX_HEX_BYTES).toString('hex')}`,
  )
  setJsonPath(variantBody, writePath, canary)

  const benignFact = await runWrite(benignBody)
  const cleanFact = benignFact ? await runGet() : null
  const probeFact = cleanFact ? await runWrite(variantBody) : null
  const afterFact = probeFact ? await runGet() : null
  if (!benignFact || !cleanFact || !probeFact || !afterFact)
    return unavailable('prototype_pollution: ' + TRANSPORT_HINT, TRANSPORT_HINT)
  const readPath =
    scalarLeaves(parseJsonSafe(afterFact.rawResponseBody ?? '')).find(
      ([p, v]) => v === canary && !p.some(isProtoSeg),
    )?.[0] ?? ownReadPath

  return {
    ok: true,
    request: {
      family: 'protocol_state',
      input: {
        oracle: 'authority_twin_mass_assign',
        input: {
          vulnClass: 'prototype_pollution',
          restrictedWritePath: [...writePath],
          restrictedReadPath: [...readPath],
          attackerValue: canary,
          benignFieldPath: [...benignPath],
          benignValue,
          beforeReadback: toProtocolArm(beforeFact),
          benignControlWrite: toProtocolArm(benignFact),
          cleanTwinReadback: toProtocolArm(cleanFact),
          probeWrite: toProtocolArm(probeFact),
          afterReadback: toProtocolArm(afterFact),
        },
      },
    },
    facts: [beforeFact, benignFact, cleanFact, probeFact, afterFact],
  }
}
