/**
 * Host-side differential-probe choreographies for protocol-state non-AuthZ kernel oracles:
 *   - `mass_assignment` (`evaluateAuthorityTwinMassAssign`): synthesizes the 5-arm authority twin
 *     (before readback -> control write with restricted leaf stripped + unique email rotation ->
 *     clean-twin readback -> variant write with restricted leaf + unique email rotation -> after
 *     readback) whenever the investigator cites 1 variant exchange or identical-body exchanges.
 *   - `csrf` (`evaluateCsrfBypass`): injects a host-minted high-entropy token (`kovo_csrf_<20hex>`)
 *     into the mutable free-text string leaf when the recorded value lacks sufficient entropy, then
 *     replays the full 5-arm bracket (valid same-origin control, anonymous unauth control, before
 *     readback, cross-origin token-stripped probe, after readback).
 *
 * Pure structural logic (zero app-specific vocabulary/regexes, depth bounded by
 * `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`); every verdict still comes from the untouched confirmation kernel.
 */
import { createHash, randomBytes } from 'node:crypto'
import { HostFactLog, type HostExchangeFact } from '../../host-fact-log.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import { ANTI_FORGERY_BODY_KEYS } from '../inline/choreograph-primitives.ts'
import type { NonAuthzCustodyRequest } from '../inline/non-authz-dispatch.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import { parseJsonSafe } from '../inline/verify-prove-handlers-shared.ts'

export type JsonScalar = string | number | boolean
export type ScalarLeaf = readonly [readonly string[], JsonScalar]

export interface NonAuthzChoreoResult {
  readonly request: NonAuthzCustodyRequest
  readonly facts: readonly Readonly<HostExchangeFact>[]
}

export const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(
  'authorization proxy-authorization cookie x-api-key x-auth-token'.split(' '),
)

const ANON_PRINCIPAL = 'anon'
const CROSS_ORIGIN_VALUE = 'https://cross-origin.example.invalid'
const MUTATING_METHODS: ReadonlySet<string> = new Set('POST PUT PATCH DELETE'.split(' '))
const HOP_HEADERS: ReadonlySet<string> = new Set(
  'host content-length connection transfer-encoding'.split(' '),
)
const ANTI_FORGERY_HEADERS: ReadonlySet<string> = new Set(
  'x-csrf-token x-xsrf-token csrf-token xsrf-token x-csrftoken x-antiforgery-token'.split(' '),
)
const EMAIL_SHAPE_RE = /^([^\s@+]+)(?:\+[^\s@]+)?@([^\s@]+\.[^\s@]+)$/
const SINGLE_TOKEN_RE = /^(?:[a-z0-9]+(?:[_.:-][a-z0-9]+)*|[A-Z0-9]+(?:[_.:-][A-Z0-9]+)*)$/
const CSRF_CANARY_MIN_CHARS = 12
const CSRF_CANARY_MIN_UNIQUE = 8
const CSRF_CANARY_HEX_BYTES = 10
const UNIQUE_SUFFIX_HEX_BYTES = 4

/** A JSON body nested past `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`: projection fails closed instead of dropping fields. */
export class NonAuthzLeafDepthExceededError extends Error {
  readonly failureCode = 'payload_leaf_depth_exceeded'
  readonly maxDepth: number
  constructor(maxDepth: number) {
    super(`JSON body nests deeper than the ${maxDepth}-level verify leaf ceiling`)
    this.name = 'NonAuthzLeafDepthExceededError'
    this.maxDepth = maxDepth
  }
}

/** Own-property scalar leaves of a JSON value (arrays indexed); throws past the registered depth ceiling. */
export function scalarLeaves(
  node: unknown,
  path: readonly string[] = [],
  out: ScalarLeaf[] = [],
): ScalarLeaf[] {
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean')
    out.push([path, node])
  else if (node !== null && typeof node === 'object') {
    const entries = Object.entries(node as Record<string, unknown>)
    if (entries.length > 0 && path.length >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
      throw new NonAuthzLeafDepthExceededError(VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
    for (const [k, v] of entries) scalarLeaves(v, [...path, k], out)
  }
  return out
}

export const samePath = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((seg, i) => seg === b[i])

export const isProtoSeg = (seg: string): boolean =>
  seg === '__proto__' || seg === 'prototype' || seg === 'constructor'

function credentialFingerprint(fact: Readonly<HostExchangeFact>): string | null {
  const presented = Object.entries(fact.requestHeaders)
    .filter(([k, v]) => CREDENTIAL_HEADERS.has(k.toLowerCase()) && v.trim().length > 0)
    .map(([k, v]) => `${k.toLowerCase()}:${v.trim()}`)
    .sort()
    .join('\n')
  const basis = presented || (fact.actor ? `persona:${fact.actor}` : '')
  return basis ? createHash('sha256').update(basis).digest('hex') : null
}

export function toProtocolArm(fact: Readonly<HostExchangeFact>) {
  return {
    exchangeId: fact.exchangeId,
    seq: fact.seq,
    origin: fact.origin,
    method: fact.method,
    pathAndQuery: fact.pathAndQuery,
    status: fact.status ?? 0,
    requestJson: parseJsonSafe(fact.rawRequestBody ?? ''),
    responseJson: parseJsonSafe(fact.rawResponseBody ?? ''),
    principalId: fact.actor ?? null,
    credentialFingerprint: credentialFingerprint(fact),
    requestOrigin: fact.requestHeaders.origin ?? fact.requestHeaders.Origin ?? null,
    startedAtMs: fact.startedAt ?? fact.timestampMs ?? null,
    endedAtMs:
      fact.startedAt !== undefined && fact.durationMs !== undefined
        ? fact.startedAt + fact.durationMs
        : null,
  }
}

const pathOnly = (p: string): string => {
  const q = p.indexOf('?')
  return q >= 0 ? p.slice(0, q) : p
}

const parseJsonObj = (raw: string | null | undefined): Record<string, unknown> | null => {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

function cloneJson(node: unknown, depth = 0): unknown {
  if (node === null || typeof node !== 'object') return node
  if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
    throw new NonAuthzLeafDepthExceededError(VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
  if (Array.isArray(node)) return node.map(item => cloneJson(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>))
    out[k] = cloneJson(v, depth + 1)
  return out
}

function readJsonPath(root: unknown, path: readonly string[]): { found: boolean; value: unknown } {
  let cur: unknown = root
  for (const seg of path) {
    if (cur === null || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, seg))
      return { found: false, value: undefined }
    cur = (cur as Record<string, unknown>)[seg]
  }
  return { found: true, value: cur }
}

function setJsonPath(root: Record<string, unknown>, path: readonly string[], value: JsonScalar) {
  let cur: Record<string, unknown> = root
  for (let i = 0; i < path.length - 1; i++) {
    const seg = path[i]!
    const next = cur[seg]
    cur =
      next && typeof next === 'object' && !Array.isArray(next)
        ? (next as Record<string, unknown>)
        : ((cur[seg] = {}) as Record<string, unknown>)
  }
  cur[path.at(-1)!] = value
}

function deleteJsonPath(root: Record<string, unknown>, path: readonly string[]) {
  const parents: Array<[Record<string, unknown>, string]> = []
  let cur: unknown = root
  for (let i = 0; i < path.length - 1; i++) {
    const seg = path[i]!
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return
    const rec = cur as Record<string, unknown>
    if (!Object.prototype.hasOwnProperty.call(rec, seg)) return
    parents.push([rec, seg])
    cur = rec[seg]
  }
  if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return
  delete (cur as Record<string, unknown>)[path.at(-1)!]
  for (let i = parents.length - 1; i >= 0; i--) {
    const [parent, seg] = parents[i]!
    const child = parent[seg]
    if (child && typeof child === 'object' && !Array.isArray(child) && !Object.keys(child).length)
      delete parent[seg]
  }
}

function rotateUniqueEmails(
  obj: Record<string, unknown>,
  suffix: string,
  skipPaths: readonly (readonly string[])[] = [],
): Map<string, string> {
  const map = new Map<string, string>()
  for (const [p, v] of scalarLeaves(obj)) {
    if (typeof v !== 'string' || skipPaths.some(sp => samePath(sp, p))) continue
    const m = EMAIL_SHAPE_RE.exec(v)
    if (!m) continue
    const rotated = `${m[1]}+kovo_${suffix}@${m[2]}`
    setJsonPath(obj, p, rotated)
    map.set(v, rotated)
  }
  return map
}

function substituteQueryValues(
  pathAndQuery: string,
  replacements: ReadonlyMap<string, string>,
): string {
  const qIdx = pathAndQuery.indexOf('?')
  if (qIdx < 0 || replacements.size === 0) return pathAndQuery
  const params = new URLSearchParams(pathAndQuery.slice(qIdx + 1))
  let changed = false
  for (const [k, v] of params.entries()) {
    const next = replacements.get(v)
    if (next !== undefined) {
      params.set(k, next)
      changed = true
    }
  }
  return changed ? `${pathAndQuery.slice(0, qIdx)}?${params.toString()}` : pathAndQuery
}

function buildReplayHeaders(
  raw: Readonly<Record<string, string>>,
  opts: {
    readonly hasJsonBody: boolean
    readonly stripAntiForgery?: boolean
    readonly overrideOrigin?: string
    readonly sameOriginReferer?: string
  },
): Record<string, string> {
  const out: Record<string, string> = {}
  let hasContentType = false
  for (const [k, v] of Object.entries(raw)) {
    const lc = k.toLowerCase()
    if (HOP_HEADERS.has(lc) || CREDENTIAL_HEADERS.has(lc)) continue
    if (opts.stripAntiForgery && ANTI_FORGERY_HEADERS.has(lc)) continue
    if (opts.overrideOrigin && lc === 'origin') continue
    if (opts.overrideOrigin && lc === 'referer') {
      if (opts.sameOriginReferer && v.startsWith(opts.sameOriginReferer)) out[k] = v
      continue
    }
    if (lc === 'content-type') hasContentType = true
    out[k] = v
  }
  if (opts.overrideOrigin) out.origin = opts.overrideOrigin
  if (opts.hasJsonBody && !hasContentType) out['content-type'] = 'application/json'
  return out
}

function makeSender(transport: LiveChoreographTransport, log: HostFactLog, origin: string) {
  return async (
    method: string,
    pathAndQuery: string,
    headers: Readonly<Record<string, string>>,
    actor: string | null,
    body?: string,
    ambientAuth?: HostExchangeFact['ambientAuth'],
  ): Promise<Readonly<HostExchangeFact> | null> => {
    const upper = method.toUpperCase()
    try {
      const res = await transport({
        origin,
        method: upper,
        path: pathAndQuery,
        headers,
        ...(body !== undefined ? { body } : {}),
        principalId: actor ?? ANON_PRINCIPAL,
      })
      return log.recordExchange({
        exchangeId: res.exchangeId,
        origin,
        method: upper,
        pathAndQuery,
        status: res.status,
        requestHeaders: headers,
        rawRequestBody: body ?? null,
        responseHeaders: res.headers ?? {},
        rawResponseBody: res.bodyText ?? null,
        actor,
        ...(ambientAuth ? { ambientAuth } : {}),
      })
    } catch {
      return null
    }
  }
}

function resolveReadbackSpec(
  target: Readonly<HostExchangeFact>,
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
) {
  const targetPath = pathOnly(target.pathAndQuery)
  const isGet = (f: Readonly<HostExchangeFact>) =>
    f.method.toUpperCase() === 'GET' && f.origin === target.origin
  const citedGets = citedFacts.filter(isGet)
  const pick =
    citedGets.find(f => pathOnly(f.pathAndQuery) === targetPath) ??
    citedGets.at(-1) ??
    sourceLog
      .orderedExchanges()
      .filter(
        f =>
          isGet(f) &&
          pathOnly(f.pathAndQuery) === targetPath &&
          (f.status ?? 0) >= 200 &&
          (f.status ?? 0) < 300,
      )
      .at(-1)
  return pick
    ? {
        pathAndQuery: pick.pathAndQuery,
        actor: pick.actor ?? target.actor,
        requestHeaders: pick.requestHeaders,
      }
    : { pathAndQuery: target.pathAndQuery, actor: target.actor, requestHeaders: {} }
}

/** True when cited facts lack a complete 5-arm differential mass-assignment trace (1 write or identical writes). */
export function needsMassAssignChoreography(facts: readonly Readonly<HostExchangeFact>[]): boolean {
  if (facts.length < 5) return true
  const [before, benign, clean, variant, after] = facts
  if (!before || !benign || !clean || !variant || !after) return true
  if ([before, clean, after].some(f => f.method.toUpperCase() !== 'GET')) return true
  if ([benign, variant].some(f => !MUTATING_METHODS.has(f.method.toUpperCase()))) return true
  const benignObj = parseJsonObj(benign.rawRequestBody)
  const variantObj = parseJsonObj(variant.rawRequestBody)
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
  const priorObj = prior ? parseJsonObj(prior.rawRequestBody) : null
  if (priorObj) {
    const diff = findDiffLeaves(scalarLeaves(priorObj), variantLeaves)
    if (diff.length > 0) return diff
  }
  const subset = sourceLog.orderedExchanges().findLast(f => {
    if (f.exchangeId === variantFact.exchangeId || !sameOp(f)) return false
    if ((f.status ?? 0) < 200 || (f.status ?? 0) >= 300) return false
    const obj = parseJsonObj(f.rawRequestBody)
    if (!obj) return false
    const leaves = scalarLeaves(obj)
    return (
      leaves.length > 0 &&
      leaves.length < variantLeaves.length &&
      leaves.every(([lp]) => variantLeaves.some(([vp]) => samePath(vp, lp)))
    )
  })
  return subset
    ? findDiffLeaves(scalarLeaves(parseJsonObj(subset.rawRequestBody)!), variantLeaves)
    : []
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

function synthesizeControlBody(
  variantBody: Record<string, unknown>,
  restrictedLeaves: readonly ScalarLeaf[],
  beforeJson: unknown,
  ctrlSuffix: string,
): { readonly body: Record<string, unknown>; readonly emailMap: Map<string, string> } {
  const restrictedPaths = restrictedLeaves.map(([p]) => p)
  const restrictedValues = new Set(restrictedLeaves.map(([, v]) => v))
  const body = cloneJson(variantBody) as Record<string, unknown>
  for (const p of restrictedPaths) deleteJsonPath(body, p)
  const emailMap = rotateUniqueEmails(body, ctrlSuffix)
  for (const [p, v] of scalarLeaves(body)) {
    if (!restrictedValues.has(v)) continue
    if (typeof v === 'string') setJsonPath(body, p, `${v}_ctrl_${ctrlSuffix}`)
    else deleteJsonPath(body, p)
  }
  if (scalarLeaves(body).length === 0) {
    const beforeLeaves = scalarLeaves(beforeJson).filter(
      ([p, v]) =>
        typeof v === 'string' &&
        v.trim().length > 0 &&
        !p.some(isProtoSeg) &&
        !restrictedPaths.some(rp => samePath(rp, p)) &&
        !restrictedValues.has(v),
    )
    const chosen = beforeLeaves.find(([, v]) => !EMAIL_SHAPE_RE.test(String(v))) ?? beforeLeaves[0]
    if (chosen) {
      const [bp, bv] = chosen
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
 * restricted variant write (rotating unique emails), and after-readback through `transport`.
 */
export async function choreographMassAssignment(
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
  transport: LiveChoreographTransport,
): Promise<NonAuthzChoreoResult | null> {
  const mutating = citedFacts.filter(
    f => MUTATING_METHODS.has(f.method.toUpperCase()) && parseJsonObj(f.rawRequestBody) !== null,
  )
  const variantFact = mutating.at(-1)
  if (!variantFact) return null
  const variantBody = parseJsonObj(variantFact.rawRequestBody)!
  const variantLeaves = scalarLeaves(variantBody)
  if (variantLeaves.length === 0) return null

  const explicitDiff = findExplicitMassDiff(variantFact, variantLeaves, mutating, sourceLog)
  const readback = resolveReadbackSpec(variantFact, citedFacts, sourceLog)
  const rbHeaders = buildReplayHeaders(readback.requestHeaders, { hasJsonBody: false })
  const writeHeaders = buildReplayHeaders(variantFact.requestHeaders, { hasJsonBody: true })

  let send = makeSender(transport, new HostFactLog(), variantFact.origin)
  const runGet = (p: string) => send('GET', p, rbHeaders, readback.actor)
  const runWrite = (body: Record<string, unknown>) =>
    send(
      variantFact.method,
      variantFact.pathAndQuery,
      writeHeaders,
      variantFact.actor,
      JSON.stringify(body),
    )

  let beforeFact = await runGet(readback.pathAndQuery)
  if (!beforeFact) return null
  const beforeJson = parseJsonSafe(beforeFact.rawResponseBody ?? '')
  const restrictedLeaves = pickRestrictedLeaves(variantLeaves, explicitDiff, beforeJson)
  if (restrictedLeaves.length === 0) return null
  const [writePath, attackerValue] = restrictedLeaves[0]!

  const ctrlSuffix = randomBytes(UNIQUE_SUFFIX_HEX_BYTES).toString('hex')
  const varSuffix = randomBytes(UNIQUE_SUFFIX_HEX_BYTES).toString('hex')
  const ctrl = synthesizeControlBody(variantBody, restrictedLeaves, beforeJson, ctrlSuffix)
  const variantBodyFresh = cloneJson(variantBody) as Record<string, unknown>
  const varEmailMap = rotateUniqueEmails(
    variantBodyFresh,
    varSuffix,
    restrictedLeaves.map(([p]) => p),
  )

  let benignFact = await runWrite(ctrl.body)
  if (!benignFact) return null
  // 409 Conflict retry for non-email unique keys: append fresh suffix to first string leaf.
  if (benignFact.status === 409 && ctrl.emailMap.size === 0) {
    const firstStr = scalarLeaves(ctrl.body).find(([, v]) => typeof v === 'string')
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

  const cleanFact = await runGet(substituteQueryValues(readback.pathAndQuery, ctrl.emailMap))
  const probeFact = cleanFact ? await runWrite(variantBodyFresh) : null
  const afterFact = probeFact
    ? await runGet(substituteQueryValues(readback.pathAndQuery, varEmailMap))
    : null
  if (!cleanFact || !probeFact || !afterFact) return null

  const cleanJson = parseJsonSafe(cleanFact.rawResponseBody ?? '')
  const afterJson = parseJsonSafe(afterFact.rawResponseBody ?? '')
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
  const [benignPath, benignValue] = benignLeaves.find(([p, v]) => {
    if (samePath(p, writePath) || samePath(p, restrictedReadPath) || v === attackerValue)
      return false
    const echoed = readJsonPath(cleanJson, p)
    return echoed.found && echoed.value === v
  }) ??
    benignLeaves.find(
      ([p, v]) =>
        !samePath(p, writePath) && !samePath(p, restrictedReadPath) && v !== attackerValue,
    ) ??
    benignLeaves[0] ?? [['benign'], '']

  return {
    request: {
      family: 'protocol_state',
      input: {
        oracle: 'authority_twin_mass_assign',
        input: {
          vulnClass: 'mass_assignment',
          restrictedWritePath: [...writePath],
          restrictedReadPath: [...restrictedReadPath],
          attackerValue,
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

function hasAntiForgeryArtifact(fact: Readonly<HostExchangeFact>): boolean {
  if (Object.keys(fact.requestHeaders).some(k => ANTI_FORGERY_HEADERS.has(k.toLowerCase())))
    return true
  const obj = parseJsonObj(fact.rawRequestBody)
  return obj ? Object.keys(obj).some(k => ANTI_FORGERY_BODY_KEYS.has(k.toLowerCase())) : false
}

function stripAntiForgeryBodyFields(obj: Record<string, unknown>): Record<string, unknown> {
  const cloned = cloneJson(obj) as Record<string, unknown>
  for (const k of Object.keys(cloned)) {
    if (ANTI_FORGERY_BODY_KEYS.has(k.toLowerCase())) delete cloned[k]
  }
  return cloned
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

/**
 * Host-minted high-entropy token injection + 5-arm differential replay for `csrf` (`evaluateCsrfBypass`).
 * Injects `kovo_csrf_<20hex>` into the mutable string leaf whenever the recorded value lacks sufficient
 * entropy (or would collide with the control/before state), then runs valid same-origin control,
 * anonymous unauth control, before readback, cross-origin token-stripped probe, and after readback.
 */
export async function choreographCsrf(
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
  transport: LiveChoreographTransport,
): Promise<NonAuthzChoreoResult | null> {
  const mutating = citedFacts.filter(
    f => MUTATING_METHODS.has(f.method.toUpperCase()) && parseJsonObj(f.rawRequestBody) !== null,
  )
  const probeFact = mutating.at(-1)
  if (!probeFact) return null
  const probeBodyRaw = parseJsonObj(probeFact.rawRequestBody)!
  scalarLeaves(probeBodyRaw) // Fail closed on depth ceiling before any network I/O.

  const targetPath = pathOnly(probeFact.pathAndQuery)
  const sameTarget = (f: Readonly<HostExchangeFact>): boolean =>
    f.origin === probeFact.origin &&
    f.method.toUpperCase() === probeFact.method.toUpperCase() &&
    pathOnly(f.pathAndQuery) === targetPath &&
    parseJsonObj(f.rawRequestBody) !== null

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

  const validBody =
    parseJsonObj(validBase.rawRequestBody) ?? (cloneJson(probeBodyRaw) as Record<string, unknown>)
  const probeBody = stripAntiForgeryBodyFields(probeBodyRaw)
  const readback = resolveReadbackSpec(probeFact, citedFacts, sourceLog)
  const rbHeaders = buildReplayHeaders(readback.requestHeaders, { hasJsonBody: false })
  const crossHeaders = buildReplayHeaders(probeFact.requestHeaders, {
    hasJsonBody: true,
    stripAntiForgery: true,
    overrideOrigin: crossOrigin,
  })
  const validHeaders = buildReplayHeaders(validBase.requestHeaders, {
    hasJsonBody: true,
    overrideOrigin: probeFact.origin,
    sameOriginReferer: probeFact.origin,
  })

  const send = makeSender(transport, new HostFactLog(), probeFact.origin)
  const sendMut = (
    headers: Readonly<Record<string, string>>,
    actor: string | null,
    body: Record<string, unknown>,
    auth: HostExchangeFact['ambientAuth'],
  ) => send(probeFact.method, probeFact.pathAndQuery, headers, actor, JSON.stringify(body), auth)
  const sendRead = () =>
    send('GET', readback.pathAndQuery, rbHeaders, victimActor, undefined, ambientAuth)

  const validFact = await sendMut(validHeaders, victimActor, validBody, ambientAuth)
  const unauthFact = validFact ? await sendMut(crossHeaders, null, probeBody, 'unknown') : null
  const beforeFact = unauthFact ? await sendRead() : null
  if (!validFact || !unauthFact || !beforeFact) return null

  const beforeKeys = new Set(
    scalarLeaves(parseJsonSafe(beforeFact.rawResponseBody ?? '')).map(([p]) => p.at(-1)!),
  )
  const stringLeaves = scalarLeaves(probeBody).filter(
    ([p, v]) => typeof v === 'string' && !ANTI_FORGERY_BODY_KEYS.has(p.at(-1)!.toLowerCase()),
  )
  if (stringLeaves.length === 0) return null

  const chosen =
    stringLeaves.find(([p, v]) => beforeKeys.has(p.at(-1)!) && !EMAIL_SHAPE_RE.test(String(v))) ??
    stringLeaves.find(([p]) => beforeKeys.has(p.at(-1)!)) ??
    stringLeaves.find(([, v]) => !EMAIL_SHAPE_RE.test(String(v))) ??
    stringLeaves[0]!
  const [targetLeafPath, origVal] = chosen
  const origStr = String(origVal)
  const needsFreshToken =
    !hasSufficientCanaryEntropy(origStr) ||
    (beforeFact.rawResponseBody ?? '').includes(origStr) ||
    JSON.stringify(validBody).includes(origStr)
  const canary = needsFreshToken
    ? `kovo_csrf_${randomBytes(CSRF_CANARY_HEX_BYTES).toString('hex')}`
    : origStr.trim()
  if (needsFreshToken) setJsonPath(probeBody, targetLeafPath, canary)

  const crossFact = await sendMut(crossHeaders, victimActor, probeBody, ambientAuth)
  const afterFact = crossFact ? await sendRead() : null
  if (!crossFact || !afterFact) return null

  return {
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
