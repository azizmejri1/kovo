/**
 * Host-side differential-probe choreographies for protocol-state non-AuthZ kernel oracles:
 *   - `mass_assignment` (`evaluateAuthorityTwinMassAssign`): synthesizes the 5-arm authority twin
 *     (before readback -> control write with restricted leaf stripped + unique email rotation ->
 *     clean-twin readback -> variant write with restricted leaf + unique email rotation -> after
 *     readback) whenever the investigator cites 1 variant exchange or identical-body exchanges.
 *   - `csrf` (`evaluateCsrfBypass`): injects a host-minted high-entropy token (`kovo_csrf_<20hex>`)
 *     into the free-text leaf of a JSON or form-encoded write, then replays the full 5-arm bracket
 *     (valid same-origin control, anonymous unauth control, before readback, cross-origin
 *     token-stripped probe, after readback). Fails closed before any write unless the victim session cookie is
 *     host-recorded `SameSite=None` (`csrf_samesite_blocked`); non-simple methods need a credentialed preflight grant.
 *   - `prototype_pollution` (`evaluateAuthorityTwinMassAssign`, PP class): benign twin without the prototype
 *     segment vs. a variant writing a host-minted `kovo_pp_<20hex>` canary under it.
 * `csrf` / `prototype_pollution` return a structured `ChoreoOutcome` (never a silent static fallback).
 * Pure structural logic (zero app-specific vocabulary/regexes, depth bounded by `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`);
 * every verdict comes from the untouched confirmation kernel.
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
  benignShape,
  disjointBenign,
  findDiffLeaves,
  isProtoSeg,
  JSON_CONTENT_TYPE,
  makeSender,
  observeCsrfTokenTags,
  parseJsonObj,
  pathOnly,
  pickRestrictedLeaves,
  PREEXISTING_HINT,
  protocolReadPayload,
  readbackValues,
  readJsonPath,
  resolveReadbackSpec,
  resolveVictimCookieSameSite,
  rotateUniqueEmails,
  samePath,
  scalarLeaves,
  sendBrowserReachableProbe,
  sessionValuesOf,
  setJsonPath,
  stripAntiForgeryDeep,
  stripAntiForgeryQuery,
  substituteQueryValues,
  toProtocolArm,
  type ScalarLeaf,
} from './non-authz-choreo-primitives.ts'
import { decodedOperationKey, isDecodedRead, isDecodedWrite } from './non-authz-decoded-op.ts'
import {
  choreoInputScope,
  hasGraphqlErrors,
  hasJsonRpcError,
  isPlainObject,
  pickReadbackBenignLeaf,
} from './non-authz-choreo-envelope.ts'
import {
  extractProtocolInputScope,
  framedReadback,
  protocolArmOf,
  unframePath,
} from './protocol-input-scope.ts'

export interface NonAuthzChoreoResult {
  readonly request: NonAuthzCustodyRequest
  readonly facts: readonly Readonly<HostExchangeFact>[]
  readonly target?: Readonly<HostExchangeFact> // mutating arm the finding binds to (facts end on the readback)
}
/** Choreography verdict: the 5-arm custody request, or a structured reason it could not be built (never a fallback). */
export type ChoreoOutcome =
  | ({ readonly ok: true } & NonAuthzChoreoResult)
  | { readonly ok: false; readonly reason: string; readonly hint: string }
const unavailable = (reason: string, hint: string): ChoreoOutcome => ({ ok: false, reason, hint })
const TRANSPORT_HINT = 'A choreography arm got no response: retry once the target origin responds.'

const CROSS_ORIGIN_VALUE = 'https://cross-origin.example.invalid'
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
  pathOnly(a.pathAndQuery) === pathOnly(b.pathAndQuery) &&
  decodedOperationKey(a) === decodedOperationKey(b)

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

/** True when cited facts lack a complete 5-arm differential mass-assignment trace (1 write or identical writes). */
export function needsMassAssignChoreography(facts: readonly Readonly<HostExchangeFact>[]): boolean {
  if (facts.length < 5) return true
  const [before, benign, clean, variant, after] = facts
  if (!before || !benign || !clean || !variant || !after) return true
  if ([before, clean, after].some(f => !isDecodedRead(f))) return true
  if ([benign, variant].some(f => !isDecodedWrite(f))) return true
  // Both writes must share one authenticated session; otherwise re-choreograph under one writer.
  if (!isAuthenticatedActor(variant.actor) || benign.actor !== variant.actor) return true
  const benignObj = inputRoot(benign.rawRequestBody)
  const variantObj = inputRoot(variant.rawRequestBody)
  if (!benignObj || !variantObj) return true
  const bLeaves = scalarLeaves(benignObj)
  return !scalarLeaves(variantObj).some(([vp]) => !bLeaves.some(([bp]) => samePath(bp, vp)))
}

function findExplicitMassDiff(
  variantFact: Readonly<HostExchangeFact>,
  variantLeaves: readonly ScalarLeaf[],
  mutating: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
  scope: readonly string[] | null,
): ScalarLeaf[] {
  // Same logical write only (never a POST query on a multiplexed route); leaves compared inside the input scope.
  const sameOp = (f: Readonly<HostExchangeFact>) => isDecodedWrite(f) && sameWriteOp(f, variantFact)
  const scopedLeaves = (f: Readonly<HostExchangeFact>): ScalarLeaf[] => {
    const obj = inputRoot(f.rawRequestBody)
    return obj ? scalarLeaves(obj).filter(inScope(scope)) : []
  }
  const prior = mutating.slice(0, -1).reverse().find(sameOp)
  const priorLeaves = prior ? scopedLeaves(prior) : []
  if (priorLeaves.length > 0) {
    const diff = findDiffLeaves(priorLeaves, variantLeaves)
    if (diff.length > 0) return diff
  }
  const subset = sourceLog.orderedExchanges().findLast(f => {
    if (f.exchangeId === variantFact.exchangeId || !sameOp(f)) return false
    if ((f.status ?? 0) < 200 || (f.status ?? 0) >= 300) return false
    const leaves = scopedLeaves(f)
    return (
      leaves.length > 0 &&
      leaves.length < variantLeaves.length &&
      leaves.every(([lp]) => variantLeaves.some(([vp]) => samePath(vp, lp)))
    )
  })
  return subset ? findDiffLeaves(scopedLeaves(subset), variantLeaves) : []
}

const MISSING_BENIGN = unavailable(
  'mass_assignment: mass_assign_missing_benign_field',
  'Cite a write containing at least one ordinary writable field alongside the restricted field.',
)

/**
 * DTO write path per leaf key, from the variant and every same-operation session write in the same input scope: the
 * only places a readback value may be written back (never response-only keys copied into the write body).
 */
function dtoPathsOf(
  variantFact: Readonly<HostExchangeFact>,
  sourceLog: HostFactLog,
  scope: readonly string[] | null,
): Map<string, readonly string[]> {
  const out = new Map<string, readonly string[]>()
  const writes = [
    variantFact,
    ...sourceLog.orderedExchanges().filter(f => sameWriteOp(f, variantFact) && !isDecodedRead(f)),
  ]
  for (const f of writes) {
    const input = choreoInputScope(f.rawRequestBody)
    const sameScope = (input?.scope ?? null)?.join('.') === scope?.join('.')
    if (!input || !sameScope) continue
    for (const [p] of scalarLeaves(input.root).filter(inScope(scope)))
      if (!out.has(p.at(-1)!)) out.set(p.at(-1)!, p)
  }
  return out
}

function synthesizeControlBody(
  variantBody: Record<string, unknown>,
  restrictedLeaves: readonly ScalarLeaf[],
  beforeJson: unknown,
  ctrlSuffix: string,
  scope: readonly string[] | null,
  dto: { readonly paths: ReadonlyMap<string, readonly string[]>; readonly strict: boolean },
): { readonly body: Record<string, unknown>; readonly emailMap: Map<string, string> } {
  const restrictedPaths = restrictedLeaves.map(([p]) => p)
  const restrictedValues = new Set(restrictedLeaves.map(([, v]) => v))
  const body = cloneJson(variantBody) as Record<string, unknown>
  for (const p of restrictedPaths) deleteAt(body, p)
  const emailMap = rotateUniqueEmails(body, ctrlSuffix)
  // Nested copies of a restricted key anywhere in the input object (e.g. `data.role` + `data.settings.role`).
  const restrictedKeys = new Set(restrictedPaths.map(p => p.at(-1)!))
  for (const [p] of scalarLeaves(body).filter(inScope(scope)))
    if (restrictedKeys.has(p.at(-1)!)) deleteAt(body, p)
  // The kernel scans the WHOLE control body for the restricted value, so scrub outside the input scope too.
  for (const [p, v] of scalarLeaves(body)) {
    if (!restrictedValues.has(v)) continue
    if (typeof v === 'string') setJsonPath(body, p, `${v}_ctrl_${ctrlSuffix}`)
    else deleteAt(body, p)
  }
  if (!scalarLeaves(body).filter(inScope(scope)).some(benignShape)) {
    const chosen = pickReadbackBenignLeaf(beforeJson, restrictedLeaves, dto)
    if (chosen) {
      const [rp, bv] = chosen
      const bp = dto.paths.get(rp.at(-1)!) ?? (scope ? [...scope, rp.at(-1)!] : rp)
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
 * DTO-relative, readbacks protocol-decoded (Flight, `POST /graphql` queries replayed with their own method + body).
 * Every unbuildable twin is a structured `ok: false` (never a positional fallback).
 */
export async function choreographMassAssignment(
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
  transport: LiveChoreographTransport,
  writers: readonly WriterPersona[] = [],
): Promise<ChoreoOutcome> {
  const mutating = citedFacts.filter(f => isDecodedWrite(f) && inputRoot(f.rawRequestBody) !== null)
  if (mutating.length === 0)
    return unavailable(
      'mass_assignment: no cited state-changing exchange carries a decodable JSON input body',
      'Cite the write (JSON, GraphQL, tRPC, or Server Action body) that sets the restricted field, recorded by http_send.',
    )
  const session = resolveWriteSession(mutating, writers)
  if (!session)
    return unavailable(`mass_assignment: mass_assign_${AUTH_ACTOR_REASON}`, AUTH_ACTOR_HINT)
  const { fact: variantFact, actor: writer } = session
  const input = choreoInputScope(variantFact.rawRequestBody)!
  const { root: variantBody, scope, frame } = input
  // A non-GET read (GraphQL / tRPC query) is compared in the kernel's coordinates: its decoded data payload.
  const readJson = (f: Readonly<HostExchangeFact>) =>
    f.method.toUpperCase() === 'GET' ? framedReadback(f, input) : protocolReadPayload(f)
  const arm = (f: Readonly<HostExchangeFact>) => protocolArmOf(f, input.kind === 'trpc')
  const variantLeaves = scalarLeaves(variantBody).filter(inScope(scope))
  if (variantLeaves.length === 0)
    return unavailable(
      'mass_assignment: the cited write carries no scalar field inside its input object',
      'Cite a write whose input object sets the restricted field alongside an ordinary writable field.',
    )

  const priorAndVariant = mutating.slice(0, mutating.indexOf(variantFact) + 1)
  const explicitDiff = findExplicitMassDiff(
    variantFact,
    variantLeaves,
    priorAndVariant,
    sourceLog,
    scope,
  )
  const readback = resolveReadbackSpec(variantFact, citedFacts, sourceLog, {
    preferKeys: variantLeaves.map(([p]) => p.at(-1)!),
  })
  const reader = isAuthenticatedActor(readback.actor) ? readback.actor : writer
  const rbHeaders = buildReplayHeaders(
    readback.requestHeaders,
    readback.body !== undefined ? { bodyCodec: 'json' } : {},
  )
  const writeHeaders = buildReplayHeaders(variantFact.requestHeaders, { bodyCodec: 'json' })
  const transportFailed = unavailable(`mass_assignment: ${TRANSPORT_HINT}`, TRANSPORT_HINT)

  let send = makeSender(transport, new HostFactLog(), variantFact.origin)
  const runGet = (p: string) => send(readback.method, p, rbHeaders, reader, readback.body)
  const runWrite = (body: Record<string, unknown>) =>
    send(variantFact.method, variantFact.pathAndQuery, writeHeaders, writer, JSON.stringify(body))

  let beforeFact = await runGet(readback.pathAndQuery)
  if (!beforeFact) return transportFailed
  const beforeJson = readJson(beforeFact)
  const restrictedLeaves = pickRestrictedLeaves(variantLeaves, explicitDiff, beforeJson, key =>
    sessionValuesOf(sourceLog, key),
  )
  if (typeof restrictedLeaves === 'string') return unavailable(restrictedLeaves, PREEXISTING_HINT)
  const [writePath, attackerValue] = restrictedLeaves[0]!

  const ctrlSuffix = randomBytes(UNIQUE_SUFFIX_HEX_BYTES).toString('hex')
  const varSuffix = randomBytes(UNIQUE_SUFFIX_HEX_BYTES).toString('hex')
  const dto = {
    paths: dtoPathsOf(variantFact, sourceLog, scope),
    strict: input.kind === 'graphql' || input.jsonRpc,
  }
  const ctrl = synthesizeControlBody(
    variantBody,
    restrictedLeaves,
    beforeJson,
    ctrlSuffix,
    scope,
    dto,
  )
  const variantBodyFresh = cloneJson(variantBody) as Record<string, unknown>
  for (const [p, v] of restrictedLeaves) setJsonPath(variantBodyFresh, p, v)
  const varEmailMap = rotateUniqueEmails(
    variantBodyFresh,
    varSuffix,
    restrictedLeaves.map(([p]) => p),
  )

  const benignOk = disjointBenign([writePath], attackerValue)
  const ctrlBenign = () => scalarLeaves(ctrl.body).filter(inScope(scope)).filter(benignShape)
  if (!ctrlBenign().some(benignOk)) return MISSING_BENIGN
  let benignFact = await runWrite(ctrl.body)
  if (!benignFact) return transportFailed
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
      if (!beforeFact || !benignFact) return transportFailed
    }
  }

  if (input.kind === 'graphql' && hasGraphqlErrors(benignFact))
    return unavailable(
      `mass_assignment: the benign control write (restricted input field stripped) returned GraphQL errors (HTTP ${benignFact.status ?? 0})`,
      'Cite a GraphQL mutation whose input object stays valid without the restricted field (pass optional fields in variables).',
    )
  if (input.jsonRpc && hasJsonRpcError(benignFact))
    return unavailable(
      `mass_assignment: the benign control call (restricted argument stripped) returned a JSON-RPC error (HTTP ${benignFact.status ?? 0})`,
      'Cite a JSON-RPC call whose arguments stay valid without the restricted field (include an ordinary writable argument).',
    )
  const bs = benignFact.status ?? 0
  const schemaHint = bs === 400 || bs === 422 ? ', input schema validation' : ''
  if (bs < 200 || bs >= 300)
    return unavailable(
      `mass_assignment: the benign control write (restricted field stripped) was rejected (HTTP ${bs}${schemaHint})`,
      'Cite a write whose input stays schema-valid without the restricted field (keep every required field in the body).',
    )
  const cleanFact = await runGet(substituteQueryValues(readback.pathAndQuery, ctrl.emailMap))
  const probeFact = cleanFact ? await runWrite(variantBodyFresh) : null
  const afterFact = probeFact
    ? await runGet(substituteQueryValues(readback.pathAndQuery, varEmailMap))
    : null
  if (!cleanFact || !probeFact || !afterFact) return transportFailed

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

  const benignLeaves = ctrlBenign().filter(
    disjointBenign([writePath, restrictedReadPath], attackerValue),
  )
  const echoed = ([p, v]: ScalarLeaf) => readbackValues(cleanJson, p).includes(v)
  const benignLeaf = benignLeaves.find(echoed) ?? benignLeaves[0]
  if (!benignLeaf) return MISSING_BENIGN
  const [benignPath, benignValue] = benignLeaf
  // Where the clean twin echoes the benign value (re-rooted reads: GraphQL `data`, envelopes), else the write path.
  const benignReadPath = readJsonPath(cleanJson, benignPath).found
    ? benignPath
    : scalarLeaves(cleanJson).find(
        ([p, v]) => v === benignValue && p.at(-1) === benignPath.at(-1) && !p.some(isProtoSeg),
      )?.[0]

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
          ...(benignReadPath ? { benignReadPath: unframePath(benignReadPath, frame) } : {}),
          beforeReadback: arm(beforeFact),
          benignControlWrite: arm(benignFact),
          cleanTwinReadback: arm(cleanFact),
          probeWrite: arm(probeFact),
          afterReadback: arm(afterFact),
        },
      },
    },
    facts: [beforeFact, benignFact, cleanFact, probeFact, afterFact],
    target: probeFact,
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
  const mutating = citedFacts.filter(f => isDecodedWrite(f) && decodeRequestBody(f) !== null)
  const probeFact = mutating.at(-1)
  if (!probeFact)
    return unavailable(
      'csrf: no cited state-changing exchange carries a JSON or form-encoded body',
      "Cite the victim's state-changing request (JSON or application/x-www-form-urlencoded body) recorded by http_send.",
    )
  const { codec, obj: probeBodyRaw } = decodeRequestBody(probeFact)!
  scalarLeaves(probeBodyRaw) // Fail closed on depth ceiling before any network I/O.

  const sameTarget = (f: Readonly<HostExchangeFact>): boolean =>
    isDecodedWrite(f) && sameWriteOp(f, probeFact) && decodeRequestBody(f) !== null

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
  // A browser withholds `SameSite=Lax|Strict` cookies (and unspecified = default `Lax`) on a cross-site write, so a
  // cookie-carried probe is only browser-reachable when the app explicitly set `SameSite=None`. Gate before any I/O.
  const sameSite =
    carrier === 'cookie' ? resolveVictimCookieSameSite(sourceLog, [probeFact, validBase]) : null
  if (sameSite !== null && sameSite !== 'None')
    return unavailable(
      `csrf: csrf_samesite_blocked — the victim session cookie is SameSite=${sameSite} (host-recorded or browser default)`,
      'A cross-site page cannot carry this session cookie; CSRF needs a SameSite=None session cookie on the cited write.',
    )

  // Kernel contract: token tags come from what each arm carried on the wire (`observeCsrfTokenTags`). Soundness rests
  // on the probe being a request a hostile page's browser can genuinely send: SameSite=None session cookie; token
  // stripped from headers, query, and nested body; CORS-safelisted headers only; a preflight-free method and
  // content-type unless a credentialed preflight grants them.
  const tokenObserved = hasAntiForgeryArtifact(validBase)
  const valid = decodeRequestBody(validBase) ?? { codec, obj: cloneJson(probeBodyRaw) }
  const validBody = valid.obj as Record<string, unknown>
  const probeBody = stripAntiForgeryDeep(probeBodyRaw).value as Record<string, unknown>
  const probePath = stripAntiForgeryQuery(probeFact.pathAndQuery).pathAndQuery
  // The CSRF kernel binds GET readbacks only.
  const readback = resolveReadbackSpec(probeFact, citedFacts, sourceLog, { getOnly: true })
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

  // Canary only inside the input DTO (GraphQL `variables`, tRPC `{ json }`), never the envelope's document / op name.
  const probeScope =
    codec === 'json' ? (choreoInputScope(probeFact.rawRequestBody)?.scope ?? null) : null
  const stringLeaves = scalarLeaves(probeBody)
    .filter(inScope(probeScope))
    .filter(([p, v]) => typeof v === 'string' && !isAntiForgeryName(p.at(-1)!))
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
  if (probe.kind === 'method_preflight_denied')
    return unavailable(
      `csrf: csrf_preflight_required — ${probe.method} always triggers a CORS preflight and the credentialed` +
        ` cross-origin grant was denied (HTTP ${probe.status})`,
      'A hostile page cannot send a non-simple method cross-origin without a credentialed CORS preflight grant.',
    )
  const crossFact = probe.kind === 'sent' ? probe.fact : null
  const afterFact = crossFact ? await sendRead() : null
  if (!crossFact || !afterFact) return unavailable('csrf: ' + TRANSPORT_HINT, TRANSPORT_HINT)
  const tokens = observeCsrfTokenTags({
    tokenObserved,
    control: validFact,
    unauth: unauthFact,
    probe: crossFact,
  })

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
            csrfToken: tokens.control,
            requestOrigin: probeFact.origin,
            credentialCarrier: carrier,
          },
          unauthControl: {
            ...toProtocolArm(unauthFact),
            principalId: null,
            credentialFingerprint: null,
            csrfToken: tokens.unauth,
            requestOrigin: crossOrigin,
            credentialCarrier: null,
          },
          beforeReadback: toProtocolArm(beforeFact),
          crossOriginProbe: {
            ...toProtocolArm(crossFact),
            csrfToken: tokens.probe,
            requestOrigin: crossOrigin,
            credentialCarrier: carrier,
          },
          afterReadback: toProtocolArm(afterFact),
        },
      },
    },
    facts: [validFact, unauthFact, beforeFact, crossFact, afterFact],
    target: crossFact,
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
    isDecodedWrite(f)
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
  const rbHeaders = buildReplayHeaders(
    readback.requestHeaders,
    readback.body !== undefined ? { bodyCodec: 'json' } : {},
  )
  const writeHeaders = buildReplayHeaders(variantFact.requestHeaders, { bodyCodec: 'json' })
  const reader = isAuthenticatedActor(readback.actor) ? readback.actor : writer
  const runGet = () =>
    send(readback.method, readback.pathAndQuery, rbHeaders, reader, readback.body)
  const readPayload = (f: Readonly<HostExchangeFact>): unknown =>
    f.method.toUpperCase() === 'GET'
      ? parseJsonSafe(f.rawResponseBody ?? '')
      : protocolReadPayload(f)
  const runWrite = (body: Record<string, unknown>) =>
    send(variantFact.method, variantFact.pathAndQuery, writeHeaders, writer, JSON.stringify(body))

  const beforeFact = await runGet()
  if (!beforeFact) return unavailable('prototype_pollution: ' + TRANSPORT_HINT, TRANSPORT_HINT)
  const benignLeaf = pickFreeTextLeaf(
    scalarLeaves(benignBody).filter(([p]) => !samePath(p, ownReadPath)),
    readPayload(beforeFact),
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
    scalarLeaves(readPayload(afterFact)).find(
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
    target: probeFact,
  }
}
