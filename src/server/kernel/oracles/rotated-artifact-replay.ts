/**
 * Structural Rotated-Artifact Replay Witness (`rotated_artifact_replay`). Pure, sync, fail-closed, zero regex/wordlists.
 * Proves strictly sequential reuse of a server-rotated single-use credential artifact over host-recorded
 * `EvidenceFactGraph` facts: host-attested mint `X` -> `redeem1(X) -> X1 !== X` -> strictly sequential
 * `redeem2(X) -> X2` (fresh, `!== X, X1`) -> denied paired host-minted bogus-artifact control -> live 2xx self-read
 * authenticating strictly with `X2`, with full principal isolation. Never models concurrent races.
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { AUTH_HDR_KEYS } from '../fact-graph/builder.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { foldOutcome, outcomeIsClientRejection, outcomeIsOk, outcomeIsRedirect } from '../support/typed-outcome.ts'
import { extractWireLeafSet, wireHeaderValues, type WireLeaf } from '../wire-leaves.ts'
import { credAtoms, pathOnly, responseText, serialize } from './identity-binding.ts'

export interface RotatedArtifactReplayClaim {
  readonly actorPrincipal: string
  readonly mintExchangeId: string
  readonly redeem1ExchangeId: string
  readonly redeem2ExchangeId: string
  readonly bogusControlExchangeId: string
  readonly liveReadExchangeId: string
  readonly artifact: string
  readonly rotatedArtifact1: string
  readonly rotatedArtifact2: string
  readonly bogusArtifact: string
  readonly redeem1DurationMs?: number | null
  readonly liveReadControlExchangeId?: string
}

export interface RotatedArtifactReplayInput {
  readonly graph: EvidenceFactGraph
  readonly claim: RotatedArtifactReplayClaim
}

export interface RotatedArtifactReplayVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'rotated_artifact_replay'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly actor: string | null
    readonly mintExchangeId: string | null
    readonly redeem1ExchangeId: string | null
    readonly redeem2ExchangeId: string | null
    readonly bogusControlExchangeId: string | null
    readonly liveReadExchangeId: string | null
  }
}

const MIN_ARTIFACT_LEN = 12
const MIN_PRIOR_CRED_LEN = 8
const VOLATILE_HDRS: ReadonlySet<string> = new Set([
  'date', 'x-request-id', 'x-correlation-id', 'traceparent', 'tracestate',
  'content-length', 'idempotency-key', 'x-csrf-token', 'x-xsrf-token',
])
const EMPTY_SET: ReadonlySet<string> = new Set()

type Ctx = {
  actor?: string | null; mint?: FactExchange; redeem1?: FactExchange
  redeem2?: FactExchange; bogus?: FactExchange; liveRead?: FactExchange
}
type ArtifactResponseIndex = {
  readonly truncated: boolean
  readonly byPath: ReadonlyMap<string, ReadonlySet<string>>
  readonly pathsByVal: ReadonlyMap<string, ReadonlySet<string>>
  readonly keysByVal: ReadonlyMap<string, ReadonlySet<string>>
}

const isObj = (v: unknown): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v)
const normActor = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const trimVal = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

function isStrongArtifact(s: string): boolean {
  if (s.length < MIN_ARTIFACT_LEN) return false
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); if (c <= 0x20 || c === 0x7f) return false }
  return true
}

function buildVerdict(ok: boolean, rejectedBy: string | null, reason: string, ctx: Ctx = {}): RotatedArtifactReplayVerdict {
  return Object.freeze({
    confirmed: ok,
    oracleId: 'rotated_artifact_replay',
    transport: ctx.redeem2?.transport ?? ctx.redeem1?.transport ?? 'unknown',
    rejectedBy,
    reason,
    evidence: Object.freeze({
      actor: ctx.actor ?? null,
      mintExchangeId: ctx.mint?.exchangeId ?? null,
      redeem1ExchangeId: ctx.redeem1?.exchangeId ?? null,
      redeem2ExchangeId: ctx.redeem2?.exchangeId ?? null,
      bogusControlExchangeId: ctx.bogus?.exchangeId ?? null,
      liveReadExchangeId: ctx.liveRead?.exchangeId ?? null,
    }),
  })
}

const reject = (code: string, reason: string, ctx?: Ctx): RotatedArtifactReplayVerdict => buildVerdict(false, code, reason, ctx)
const isCleanOk = (ex: FactExchange): boolean => outcomeIsOk(foldOutcome(ex)) && !ex.hasTypedDenialError && !ex.isJobStub
const isMintOk = (ex: FactExchange): boolean => {
  const o = foldOutcome(ex)
  if (outcomeIsOk(o)) return !ex.hasTypedDenialError && !ex.isJobStub
  return outcomeIsRedirect(o) && o.kind === 'redirect' && o.redirect !== 'auth_sink'
}
const isDeniedOutcome = (ex: FactExchange): boolean => {
  const o = foldOutcome(ex)
  return outcomeIsClientRejection(o) || (o.kind === 'redirect' && o.redirect === 'auth_sink')
}

function addMapSet(map: Map<string, Set<string>>, k: string, v: string): void {
  let set = map.get(k)
  if (!set) { set = new Set(); map.set(k, set) }
  set.add(v)
}

function splitAuthScheme(raw: string): { readonly scheme: string; readonly token: string } {
  const t = raw.trim()
  const sp = t.lastIndexOf(' ')
  return sp <= 0 ? { scheme: '', token: t } : { scheme: t.slice(0, sp).trim().toLowerCase(), token: t.slice(sp + 1).trim() }
}

function indexResponseArtifacts(ex: FactExchange): ArtifactResponseIndex {
  const set = extractWireLeafSet({ body: ex.responseBody, json: ex.responseJson, headers: ex.responseHeaders })
  const byPath = new Map<string, Set<string>>()
  const pathsByVal = new Map<string, Set<string>>()
  const keysByVal = new Map<string, Set<string>>()
  const record = (path: string, key: string, val: string): void => {
    const t = val.trim()
    if (!t) return
    addMapSet(byPath, path, t)
    addMapSet(pathsByVal, t, path)
    if (key) addMapSet(keysByVal, t, key)
  }
  for (const l of set.leaves as readonly WireLeaf[]) {
    record(l.path, l.key, l.value)
    if (l.format === 'hdr' && (l.key === 'authorization' || l.key === 'proxy-authorization')) {
      const { scheme, token } = splitAuthScheme(l.value)
      if (scheme && token) record(l.path, l.key, token)
    }
  }
  for (const loc of wireHeaderValues(ex.responseHeaders).values.get('location') ?? []) {
    try {
      const u = new URL(loc.trim(), 'http://kovo-local.invalid')
      for (const [k, v] of u.searchParams) record(`loc:qry:${k}`, k, v)
      if (u.hash.length > 1) for (const [k, v] of new URLSearchParams(u.hash.slice(1))) record(`loc:hash:${k}`, k, v)
    } catch { continue }
  }
  return { truncated: set.truncated, byPath, pathsByVal, keysByVal }
}

function unifiedRequestSlots(ex: FactExchange): { readonly ok: boolean; readonly slots: ReadonlyMap<string, string> } {
  const slots = new Map<string, string>()
  const bump = (counts: Map<string, number>, key: string, val: string): void => {
    const idx = counts.get(key) ?? 0
    counts.set(key, idx + 1)
    slots.set(`${key}#${idx}`, val)
  }
  const segs = pathOnly(ex).split('/').filter(Boolean)
  for (let i = 0; i < segs.length; i++) slots.set(`seg:${i}`, segs[i]!)
  const rawPq = ex.pathAndQuery.split('#', 1)[0] ?? ''
  const qAt = rawPq.indexOf('?')
  if (qAt >= 0) {
    const qCounts = new Map<string, number>()
    for (const [k, v] of new URLSearchParams(rawPq.slice(qAt + 1))) bump(qCounts, `qry:${k}`, v)
  }
  const body = extractWireLeafSet({ body: ex.requestBody, json: ex.requestJson, headers: null })
  if (body.truncated) return { ok: false, slots }
  const bCounts = new Map<string, number>()
  for (const l of body.leaves) if (l.format !== 'hdr' && l.format !== 'cookie') bump(bCounts, l.path, l.value)
  const hdrs = wireHeaderValues(ex.requestHeaders)
  if (hdrs.malformed) return { ok: false, slots }
  const hCounts = new Map<string, number>()
  for (const [k, list] of hdrs.values) {
    if (VOLATILE_HDRS.has(k)) continue
    if (k === 'cookie') {
      for (const raw of list) {
        for (const pair of raw.split(';')) {
          const eq = pair.indexOf('=')
          if (eq > 0) bump(hCounts, `ck:${pair.slice(0, eq).trim()}`, pair.slice(eq + 1).trim())
        }
      }
      continue
    }
    for (const v of list) bump(hCounts, `hdr:${k}`, v.trim())
  }
  return { ok: true, slots }
}

const isAuthSlotKey = (key: string): boolean => key.startsWith('hdr:authorization#') || key.startsWith('hdr:proxy-authorization#')
const slotMatchesArtifact = (key: string, val: string, artifact: string): boolean => {
  const t = val.trim()
  return t === artifact || (isAuthSlotKey(key) && splitAuthScheme(t).token === artifact)
}
const slotAuthScheme = (key: string, val: string): string => (isAuthSlotKey(key) ? splitAuthScheme(val).scheme : '')

function compareSlotMaps(
  a: ReadonlyMap<string, string>, b: ReadonlyMap<string, string>,
): { readonly sameKeys: boolean; readonly diffs: readonly { key: string; a: string; b: string }[] } {
  if (a.size !== b.size) return { sameKeys: false, diffs: [] }
  const diffs: Array<{ key: string; a: string; b: string }> = []
  for (const [key, av] of a) {
    if (!b.has(key)) return { sameKeys: false, diffs: [] }
    const bv = b.get(key)!
    if (av !== bv) diffs.push({ key, a: av, b: bv })
  }
  return { sameKeys: true, diffs }
}

function authHeaderAtoms(ex: FactExchange): string[] {
  const out: string[] = []
  for (const [k, list] of wireHeaderValues(ex.requestHeaders).values) {
    if (!AUTH_HDR_KEYS.has(k)) continue
    for (const raw of list) {
      if (k === 'cookie') {
        for (const pair of raw.split(';')) {
          const eq = pair.indexOf('=')
          const v = eq > 0 ? pair.slice(eq + 1).trim() : ''
          if (v) out.push(v)
        }
      } else {
        const tok = splitAuthScheme(raw).token
        if (tok) out.push(tok)
      }
    }
  }
  return out
}

function requestCarriesValue(ex: FactExchange, val: string): boolean {
  if (ex.pathAndQuery.includes(val)) return true
  try { if (decodeURIComponent(ex.pathAndQuery).includes(val)) return true }
  catch (err) { if (!(err instanceof URIError)) return true }
  if (typeof ex.requestBody === 'string' && ex.requestBody.includes(val)) return true
  if (ex.requestJson !== undefined && serialize(ex.requestJson).includes(val)) return true
  return serialize(ex.requestHeaders).includes(val)
}

const exchangeMentionsValue = (ex: FactExchange, val: string): boolean => responseText(ex).includes(val) || requestCarriesValue(ex, val)
const hasIntersection = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean => [...a].some(item => b.has(item))

function checkRotationSlotBinding(
  mintIdx: ArtifactResponseIndex, r1Idx: ArtifactResponseIndex, artifact: string, rotated1: string,
): boolean {
  const mintPaths = mintIdx.pathsByVal.get(artifact) ?? EMPTY_SET
  const r1Paths = r1Idx.pathsByVal.get(rotated1) ?? EMPTY_SET
  if (mintPaths.size === 0 || r1Paths.size === 0) return false
  if (hasIntersection(mintPaths, r1Paths)) return true
  for (const p of r1Paths) {
    const mintVals = mintIdx.byPath.get(p)
    if (mintVals && !mintVals.has(artifact)) return false
  }
  const mintKeys = mintIdx.keysByVal.get(artifact) ?? EMPTY_SET
  const r1Keys = r1Idx.keysByVal.get(rotated1) ?? EMPTY_SET
  return (mintKeys.size === 0 && r1Keys.size === 0) || hasIntersection(mintKeys, r1Keys)
}

function checkSequentialTiming(
  redeem1: FactExchange, redeem2: FactExchange, claimDur: number | null | undefined, ctx: Ctx,
): RotatedArtifactReplayVerdict | null {
  const t1 = redeem1.timestampMs, t2 = redeem2.timestampMs
  if ((t1 === null) !== (t2 === null)) return reject('concurrent_not_sequential', 'incomplete timestamps on redeem1/redeem2', ctx)
  if (t1 === null || t2 === null) return null
  const rawDur = claimDur ?? (redeem1 as { readonly durationMs?: unknown }).durationMs
  if (rawDur !== undefined && rawDur !== null && (typeof rawDur !== 'number' || !Number.isFinite(rawDur) || rawDur < 0)) {
    return reject('concurrent_not_sequential', 'invalid redeem1 durationMs', ctx)
  }
  const dur = typeof rawDur === 'number' && rawDur > 0 ? rawDur : null
  return (dur !== null ? t2 < t1 + dur : t2 <= t1)
    ? reject('concurrent_not_sequential', 'redeem2 overlapped or matched redeem1 timestamp', ctx)
    : null
}

function checkPrincipalIsolation(
  graph: EvidenceFactGraph, actor: string, custody: ReadonlySet<FactExchange>, values: readonly string[], ctx: Ctx,
): RotatedArtifactReplayVerdict | null {
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor !== null && ex.canonicalActor !== actor) {
      if (values.some(v => exchangeMentionsValue(ex, v))) {
        return reject('artifact_principal_leak', 'artifact appeared on another principal exchange', ctx)
      }
      continue
    }
    if (!custody.has(ex)) {
      const resp = responseText(ex)
      if (values.some(v => resp.includes(v))) {
        return ex.isAnonymous
          ? reject('artifact_principal_leak', 'artifact exposed in non-custody anonymous response', ctx)
          : reject('replay_not_fresh_mint', 'artifact re-emitted in non-custody response', ctx)
      }
    }
  }
  return null
}

export function evaluateRotatedArtifactReplayOracle(input: RotatedArtifactReplayInput): RotatedArtifactReplayVerdict {
  if (!isObj(input) || !isObj(input.graph) || !isObj(input.claim)) return reject('input_malformed', 'need graph/claim')
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'graph integrity failed')
  const actor = normActor(claim.actorPrincipal)
  if (!actor) return reject('principal_missing', 'actorPrincipal is required')

  const get = (id: unknown): FactExchange | undefined => (typeof id === 'string' ? graph.exchangesById.get(id) : undefined)
  const mint = get(claim.mintExchangeId), redeem1 = get(claim.redeem1ExchangeId)
  const redeem2 = get(claim.redeem2ExchangeId), bogus = get(claim.bogusControlExchangeId)
  const liveRead = get(claim.liveReadExchangeId)
  const ctx: Ctx = { actor, mint, redeem1, redeem2, bogus, liveRead }
  if (!mint || !redeem1 || !redeem2 || !bogus || !liveRead) return reject('custody_step_missing', 'missing custody exchange', ctx)
  const custody = new Set<FactExchange>([mint, redeem1, redeem2, bogus, liveRead])
  if (custody.size !== 5) return reject('custody_step_aliased', 'all 5 custody steps must be distinct', ctx)
  if (!mint.origin || [redeem1, redeem2, bogus, liveRead].some(x => x.origin !== mint.origin)) {
    return reject('origin_mismatch', 'all custody exchanges must share one non-empty origin', ctx)
  }
  if (mint.canonicalActor !== actor) return reject('actor_mismatch', 'mint must belong to actorPrincipal', ctx)
  if ([redeem1, redeem2, bogus, liveRead].some(x => x.canonicalActor !== null && x.canonicalActor !== actor)) {
    return reject('actor_mismatch', 'custody exchange belongs to a different principal', ctx)
  }
  if (!(mint.seq < redeem1.seq && redeem1.seq < redeem2.seq && redeem2.seq < liveRead.seq)) {
    return reject('custody_out_of_order', 'require mint < redeem1 < redeem2 < liveRead seq order', ctx)
  }
  if (
    (mint.timestampMs !== null && redeem1.timestampMs !== null && redeem1.timestampMs < mint.timestampMs) ||
    (redeem2.timestampMs !== null && liveRead.timestampMs !== null && liveRead.timestampMs < redeem2.timestampMs)
  ) return reject('custody_out_of_order', 'custody timestamps violate mint <= redeem1 < redeem2 <= liveRead', ctx)

  const seenAtOrBefore = (ex: FactExchange, val: string): boolean =>
    requestCarriesValue(ex, val) || graph.exchanges.some(e => e.seq < ex.seq && exchangeMentionsValue(e, val))

  // (1) Host-attested mint of strong artifact X (>= 12 chars, server-minted, unseen before mint).
  const artifact = trimVal(claim.artifact)
  if (!isStrongArtifact(artifact)) return reject('artifact_weak', 'artifact X must be >= 12 non-space chars', ctx)
  if (!isMintOk(mint)) return reject('mint_not_successful', 'mint exchange did not succeed', ctx)
  const mintIdx = indexResponseArtifacts(mint)
  if (mintIdx.truncated || !mintIdx.pathsByVal.get(artifact)?.size) {
    return reject('artifact_not_minted', 'artifact X absent from mint response leaves', ctx)
  }
  if (seenAtOrBefore(mint, artifact)) return reject('artifact_not_server_minted', 'X appeared before or in mint request', ctx)

  // (2) First redemption: sends X -> clean 2xx, minting fresh X1 !== X in the rotated slot.
  const r1Slots = unifiedRequestSlots(redeem1)
  if (!r1Slots.ok || ![...r1Slots.slots.entries()].some(([k, v]) => slotMatchesArtifact(k, v, artifact))) {
    return reject('redeem_missing_artifact', 'redeem1 request does not carry artifact X', ctx)
  }
  if (!isCleanOk(redeem1)) return reject('redeem1_not_successful', 'redeem1 did not return a clean 2xx', ctx)
  const rotated1 = trimVal(claim.rotatedArtifact1)
  if (!isStrongArtifact(rotated1) || rotated1 === artifact) {
    return reject('rotation_not_declared', 'redeem1 did not rotate X to a distinct fresh X1', ctx)
  }
  const r1Idx = indexResponseArtifacts(redeem1)
  if (r1Idx.truncated || (r1Idx.pathsByVal.get(artifact)?.size ?? 0) > 0) {
    return reject('rotation_not_declared', 'redeem1 echoed original X or response was truncated', ctx)
  }
  if (!checkRotationSlotBinding(mintIdx, r1Idx, artifact, rotated1) || seenAtOrBefore(redeem1, rotated1)) {
    return reject('rotation_not_declared', 'X1 not freshly minted at the rotated artifact slot of redeem1', ctx)
  }

  // (3) Strictly sequential second redemption: non-overlapping timestamps, identical replay of X -> fresh X2.
  const timingErr = checkSequentialTiming(redeem1, redeem2, claim.redeem1DurationMs, ctx)
  if (timingErr) return timingErr
  const r2Slots = unifiedRequestSlots(redeem2)
  const r1r2Cmp = r2Slots.ok ? compareSlotMaps(r1Slots.slots, r2Slots.slots) : { sameKeys: false, diffs: [] }
  if (
    redeem1.method !== redeem2.method || redeem1.transport !== redeem2.transport ||
    redeem1.operationKey !== redeem2.operationKey || pathOnly(redeem1) !== pathOnly(redeem2) ||
    !r1r2Cmp.sameKeys || r1r2Cmp.diffs.length !== 0
  ) return reject('redeem_replay_shape_mismatch', 'redeem2 request shape differs from redeem1', ctx)
  if (isDeniedOutcome(redeem2)) return reject('rotation_enforced', 'redeem2 replay of rotated X was denied', ctx)
  if (!isCleanOk(redeem2)) return reject('redeem2_not_successful', 'redeem2 did not return a clean 2xx', ctx)
  const rotated2 = trimVal(claim.rotatedArtifact2)
  if (!isStrongArtifact(rotated2) || rotated2 === artifact || rotated2 === rotated1) {
    return reject('replay_not_fresh_mint', 'redeem2 did not mint a fresh X2 distinct from X and X1', ctx)
  }
  const r2Idx = indexResponseArtifacts(redeem2)
  const r1Paths = r1Idx.pathsByVal.get(rotated1) ?? EMPTY_SET
  const r2Paths = r2Idx.pathsByVal.get(rotated2) ?? EMPTY_SET
  if (r2Idx.truncated || !hasIntersection(r1Paths, r2Paths) || seenAtOrBefore(redeem2, rotated2)) {
    return reject('replay_not_fresh_mint', 'X2 not freshly minted at the rotated artifact slot in redeem2', ctx)
  }
  for (const p of r2Paths) {
    const vals = r1Paths.has(p) ? r2Idx.byPath.get(p) : undefined
    if (vals && (vals.has(artifact) || vals.has(rotated1))) return reject('replay_not_fresh_mint', 'redeem2 echoed X or X1', ctx)
  }

  // (6) Principal isolation & non-custody freshness across the entire transcript.
  const isoErr = checkPrincipalIsolation(graph, actor, custody, [artifact, rotated1, rotated2], ctx)
  if (isoErr) return isoErr

  // (4) Host-minted bogus-artifact control of the same shape MUST be denied.
  const bogusVal = trimVal(claim.bogusArtifact)
  const bogusMints = graph.mintedCanaries.filter(m => m.value === bogusVal)
  if (
    !isStrongArtifact(bogusVal) || bogusMints.length !== 1 ||
    (bogusMints[0]!.persona !== null && bogusMints[0]!.persona !== actor) ||
    (bogusMints[0]!.mintExchangeId && bogusMints[0]!.mintExchangeId !== bogus.exchangeId)
  ) return reject('bogus_control_not_host_minted', 'bogusArtifact must be uniquely host-minted', ctx)
  if (
    bogusVal.split('.').length !== artifact.split('.').length ||
    bogusVal === artifact || bogusVal === rotated1 || bogusVal === rotated2 ||
    [mint, redeem1, redeem2].some(ex => responseText(ex).includes(bogusVal))
  ) return reject('bogus_control_not_paired', 'bogusArtifact shape invalid or seen in server responses', ctx)
  const bSlots = unifiedRequestSlots(bogus)
  const r1bCmp = bSlots.ok ? compareSlotMaps(r1Slots.slots, bSlots.slots) : { sameKeys: false, diffs: [] }
  const bogusPaired =
    bogus.method === redeem1.method && bogus.transport === redeem1.transport &&
    (bogus.transport === 'rest' || bogus.operationKey === redeem1.operationKey) &&
    r1bCmp.sameKeys && r1bCmp.diffs.length > 0 &&
    r1bCmp.diffs.every(
      d => slotMatchesArtifact(d.key, d.a, artifact) && slotMatchesArtifact(d.key, d.b, bogusVal) &&
        slotAuthScheme(d.key, d.a) === slotAuthScheme(d.key, d.b),
    )
  if (!bogusPaired) return reject('bogus_control_not_paired', 'bogusCtrl must differ from redeem1 only at X', ctx)
  if (!isDeniedOutcome(bogus)) return reject('artifact_not_validated', 'paired bogus-artifact control not denied', ctx)

  // (5) Liveness self-read strictly using X2 returns clean 2xx (and route is not publicly readable).
  if (!liveRead.isReadOperation) return reject('readback_not_read', 'liveRead must be a read operation', ctx)
  const liveAtoms = authHeaderAtoms(liveRead)
  const priorAtoms = new Set<string>([artifact, rotated1])
  for (const ex of graph.exchanges) {
    if (ex.seq >= redeem2.seq) continue
    for (const a of credAtoms(ex)) priorAtoms.add(a)
    for (const a of authHeaderAtoms(ex)) if (a.length >= MIN_PRIOR_CRED_LEN) priorAtoms.add(a)
  }
  if (!liveAtoms.includes(rotated2) || liveAtoms.some(a => priorAtoms.has(a)) || !isCleanOk(liveRead) || liveRead.isMasked) {
    return reject('minted_credential_not_live', 'self-read strictly with X2 did not return clean 2xx', ctx)
  }
  const sameLiveRoute = (ex: FactExchange): boolean =>
    !custody.has(ex) && ex.isAnonymous && ex.origin === liveRead.origin &&
    ex.method === liveRead.method && pathOnly(ex) === pathOnly(liveRead)
  if (graph.exchanges.some(ex => sameLiveRoute(ex) && isCleanOk(ex))) {
    return reject('anon_public_veto', 'liveRead endpoint succeeded anonymously', ctx)
  }
  if (typeof claim.liveReadControlExchangeId === 'string' && claim.liveReadControlExchangeId.trim()) {
    const liveCtrl = get(claim.liveReadControlExchangeId.trim())
    if (!liveCtrl || !sameLiveRoute(liveCtrl) || !isDeniedOutcome(liveCtrl)) {
      return reject('anon_public_veto', 'unauthenticated control on liveRead was missing or not denied', ctx)
    }
  }
  return buildVerdict(true, null, 'rotated artifact X sequentially replayed after rotation to X1, minting live X2', ctx)
}
